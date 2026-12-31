import { reportsPage } from './reportspage.js';
import { blastPage } from './blastpage.js';
import { tokenPanels } from './tokenspanel.js';
import { slackPanels } from './slackpanel.js';
import { recommendationsPage } from './recommendationspage.js';
import { aiDetectionsPage } from './aidetectpage.js';
import { incidentInvestigation } from './investigationpage.js';
import * as AID from './aidetect.js';
import { owaspPage } from './owasppage.js';
import { findingView } from './owaspfinding.js';
import { findingsPanel, configFindingPage } from './configpage.js';
import { cfgRiskPage } from './cfgriskpage.js';
import { attackView } from './attackpage.js';
import * as ATT from './attack.js';
import { remediationPage, statusDialog } from './remediationpage.js';
import { monitoringPanel, changePage } from './integritypage.js';
import * as IM from './integrity.js';
import { movedRoute, complianceId, serviceRows, serviceState, lagText as ageAgo, HEALTH_PAGES } from './nav.js';
import { detectionStateOf, qualityOf, dataStateOf, statusLabel, STATUS_TONE, STATUS_OPTIONS, SEVERITY_OPTIONS, CONFIDENCE_OPTIONS, VERDICT, verdictLabel, verdictEffect, suppressionScope, scoreTable, observedLines, baselineLines, findingsQuery, activeFilters, huntHash, ENTITY_LABEL, runAge, SETTABLE, SEVERITY_NOTE, CONFIDENCE_NOTE, SHADOW_NOTE, QUALITY } from './ueba.js';
import * as S from './soc.js';
import * as L from './syslogs.js';
import * as K from './k8s.js';
import * as AI from './ai.js';
import * as C from './cvectx.js';
import * as U from './users.js';
import * as LG from './login.js';
import * as TI from './ti.js';
import * as O from './ops.js';
import * as EV from './eventview.js';
import * as HO from './hostoverview.js';
import { setRulesUi, rulesList, changesTab, editorTab, ruleDrawer as openRule, matchExplanation, aiHelp } from './rulespage.js';
import { trackerPage } from './trackerpage.js';
import { processesPage, processTreePage } from './processpage.js';
import * as PT from './proctree.js';
import { responseChannelPanel, dispatchModal, commandModal } from './respcmdpage.js';
import * as RC from './respcmd.js';
import { ecsPage, eventBlock as ecsEventBlock } from './ecspage.js';
import { checkQuery, queryToConditions, buildQuery, operatorsFor, defaultOperator, STARTERS, describeScope, explainError, visibleColumns, serializeSearch, restoreSearch, searchLabel } from './hunt.js';
import { packageHref, readPackageParams, safeHref, verdictOf, INVENTORY, COVERAGE_NOTE, LATEST_REL, FEED_STATE, feedStateOf, feedBadgeOf, schedulerStateOf, sourceFeedLabel, sourceLabel, distroLabel, ageText, rangeText } from './pkgctx.js';
import { pageMode, inPageMode, fullPageFor, downloadFile, fluid, BAND_COLORS, h, api, qs, ApiError, section, panel, setPanels, kpi, stackedBars, barList, table, pager, drawer, closeDrawer, toast, kv, pre, ftime, ftimeFull, clockNow, looksLikeTs, kvSmart, ago, num, band,
  sevBadge, levelBadge, tags, demoTag, short, empty, errBox, loading, donut, sumBy, lineChart, heatmap, gauge, sparkline, stat, modal, icon, ent, setEnt, sevStack, REFRESH, timeBars, exportButton } from './lib.js';

const app = document.getElementById('app');
let ME = null;
let PANELS_LOADED = false;
const ICON = { 'data-health': 'overview', response: 'check', owasp: 'check', recommendations: 'intel', reports: 'file', incidents: 'layers', blast: 'layers', soc: 'grid', syslogs: 'file', ueba: 'hosts', tracker: 'check', processes: 'hosts', ecs: 'book', discover: 'search', mitre: 'grid', compliance: 'check', hygiene: 'hosts', rules: 'book', sca: 'vuln', 'config-risk': 'vuln', malware: 'alert', overview: 'overview', 'security-events': 'alert', 'threat-intel': 'intel', fim: 'file', vulnerabilities: 'vuln', containers: 'box', kubernetes: 'k8s', ai: 'ai', assets: 'hosts', ports: 'ports', admin: 'admin' };
const NAV = [
  ['Explore', [['overview', 'Overview'], ['soc', 'SOC Overview'], ['data-health', 'Data Health'], ['incidents', 'Incidents'], ['blast', 'Blast Radius'], ['recommendations', 'Recommendations'], ['assets', 'Hosts'], ['syslogs', 'System Logs']]],
  ['Endpoint security', [['sca', 'Configuration Assessment'], ['config-risk', 'Server Configuration Risk'], ['malware', 'Malware Detection'], ['fim', 'Integrity Monitoring']]],
  ['Threat intelligence', [['discover', 'Threat Hunting'], ['ueba', 'UEBA'], ['processes', 'Processes'], ['security-events', 'Security Events'], ['vulnerabilities', 'Vulnerabilities'], ['mitre', 'MITRE ATT&CK'], ['owasp', 'OWASP Top 10'], ['threat-intel', 'Threat Intelligence']]],
  ['Security operations', [['tracker', 'Alert Tracker'], ['response', 'Response Actions'], ['reports', 'Reports'], ['compliance', 'Regulatory Compliance'], ['ports', 'Network Ports'], ['hygiene', 'IT Hygiene']]],
  ['Containers', [['containers', 'Docker'], ['kubernetes', 'Kubernetes']]],
  ['Server management', [['rules', 'Rules & Decoders'], ['ecs', 'ECS Mapping'], ['ai', 'AI Analysis'], ['admin', 'Administration']]],
];

// ------------------------------------------------------------------ filter state (lives in the URL hash so drill-downs are links)
function parseHash() { const [p, q] = location.hash.replace(/^#\/?/, '').split('?'); return { page: p || 'overview', f: clean(Object.fromEntries(new URLSearchParams(q || ''))) }; }
function go(page, f) { const q = new URLSearchParams(Object.entries(f || {}).filter(([, v]) => v !== '' && v != null)).toString(); location.hash = `#/${page}${q ? '?' + q : ''}`; }
const cur = () => parseHash();
function setF(patch) { const { page, f } = cur(); go(page, { ...f, ...patch, offset: patch.offset ?? '' }); }
const clean = (f) => Object.fromEntries(Object.entries(f || {}).filter(([, v]) => v !== undefined && v !== null && v !== '' && v !== 'undefined'));
const href = (page, f) => { const q = new URLSearchParams(clean(f)).toString(); return `#/${page}${q ? '?' + q : ''}`; };
const common = (f) => ({ range: f.range, from: f.from, to: f.to, asset: f.asset, demo: f.demo });
let ASSETS = [];

const RANGES = [['15m', '15m'], ['1h', '1h'], ['6h', '6h'], ['24h', '24h'], ['7d', '7d'], ['30d', '30d'], ['90d', '90d']];
function toolbar(f, opts = {}) {
  const sel = (name, options, val) => h('select', { 'aria-label': name, onchange: (e) => setF({ [name]: e.target.value }) }, options.map(([v, l]) => h('option', { value: v, selected: (val || '') === v }, l)));
  const bar = h('div', { class: 'toolbar', role: 'search' });
  const add = (label, el) => bar.append(h('label', {}, label, el));
  if (!opts.noRange) {
    const cur = f.from ? '' : (f.range || '24h');
    bar.append(h('label', {}, 'Time range', h('span', { class: 'seg', role: 'group', 'aria-label': 'Time range' }, RANGES.map(([v, l]) => h('button', { 'aria-pressed': cur === v ? 'true' : 'false', title: 'Last ' + l, onclick: () => setF({ range: v, from: '', to: '', asof: '', offset: '' }) }, l)))));
    if (f.asof && !f.from) bar.append(h('span', { class: 'chip warn asof', role: 'status', title: 'The time window is kept as it was when you opened a result, so the same results are listed.' }, `Results as of ${ftime(f.asof.replace('T', ' ').replace('Z', ''))}`, h('button', { type: 'button', class: 'lnk', onclick: () => setF({ asof: '', offset: '' }) }, 'Show latest')));
    if (f.from) bar.append(h('span', { class: 'chip warn', title: f.from + ' → ' + f.to }, 'custom range', h('button', { class: 'lnk', onclick: () => setF({ from: '', to: '' }) }, 'reset')));
  }
  if (!opts.noAsset) add('Asset', sel('asset', [['', 'All assets']].concat(ASSETS.filter((a) => a.asset_id).map((a) => [a.asset_id, a.hostname || a.asset_id])), f.asset));
  for (const x of opts.extra || []) bar.append(x);
  if (opts.search !== false) {
    const inp = h('input', { type: 'search', placeholder: opts.searchHint || 'Search…', value: f.q || '', 'aria-label': 'Search', onkeydown: (e) => e.key === 'Enter' && setF({ q: e.target.value }) });
    add('Search', inp);
  }
  if (opts.savedFilters !== false) bar.append(savedFilters(cur().page));
  const act = Object.keys(SCOPE_LABELS).filter((k) => f[k] && !(k === 'asset' && opts.noAsset));
  if (act.length) bar.append(h('div', { class: 'scope', style: { flexBasis: '100%', margin: 0 } }, h('span', { class: 'lbl' }, 'Filters'), act.map((k) => h('span', { class: 'chip' }, h('b', {}, SCOPE_LABELS[k]), k === 'asset' ? HOSTNAME(f[k]) : f[k], h('button', { 'aria-label': 'Remove filter ' + k, title: 'Remove filter', onclick: () => setF({ [k]: '' }) }, '✕'))), act.length > 1 ? h('button', { class: 'lnk small', onclick: () => { const { page } = cur(); go(page, { range: f.range, from: f.from, to: f.to, demo: f.demo, tab: f.tab }); } }, 'Clear all') : null));
  return bar;
}
function savedFilters(page) {
  const box = h('span', { class: 'row' }); const KEY = 'siem-sf-' + page;
  const remembered = () => { try { return sessionStorage.getItem(KEY) || ''; } catch { return ''; } };
  const remember = (id) => { try { if (id) sessionStorage.setItem(KEY, id); else sessionStorage.removeItem(KEY); } catch { /* optional */ } };
  const load = async () => {
    try {
      const { rows } = await api('/filters' + qs({ page }));
      const here = location.hash.split('?')[1] || ''; const cur0 = rows.find((r) => r.filter_id === remembered());
      const sel = h('select', { 'aria-label': 'Saved filters', onchange: (e) => { const r = rows.find((x) => x.filter_id === e.target.value); remember(r ? r.filter_id : ''); if (r) location.hash = `#/${page}?${r.query}`; else load(); } },
        h('option', { value: '' }, 'Saved filters…'), rows.map((r) => h('option', { value: r.filter_id, selected: !!cur0 && cur0.filter_id === r.filter_id }, r.name)));
      put(box, sel, h('button', { title: 'Save the current filters under a new name', 'aria-label': 'Save current filters', onclick: async () => {
        const name = prompt('Name for these filters'); if (!name) return;
        const r = await api('/filters', { method: 'POST', body: { page, name, query: here } }); remember(r.filter_id); toast('Filter saved'); load();
      } }, '＋'),
      cur0 && cur0.query !== here ? h('button', { title: `Overwrite “${cur0.name}” with the current filters`, onclick: async () => { await api('/filters', { method: 'POST', body: { page, filter_id: cur0.filter_id, name: cur0.name, query: here } }); toast(`Updated “${cur0.name}”`); load(); } }, 'Update') : null,
      cur0 ? h('button', { title: `Delete the saved filter “${cur0.name}”`, onclick: () => modal('Delete saved filter', (b, close) => {
        put(b, h('p', {}, `Delete “${cur0.name}”? This removes only the saved filter, not any data.`), h('div', { class: 'row' }, h('button', { class: 'danger', onclick: async () => { await api('/filters', { method: 'POST', body: { page, filter_id: cur0.filter_id, name: cur0.name, query: cur0.query, remove: true } }); remember(''); close(); toast('Saved filter deleted'); load(); } }, 'Delete'), h('button', { onclick: close }, 'Cancel')));
      }) }, 'Delete') : null);
    } catch { /* optional feature */ }
  };
  load(); return box;
}
const can = (p) => ME && ME.permissions.includes(p);
const HOSTNAME = (id) => { const a = ASSETS.find((x) => x.asset_id === id); return a ? a.hostname : id; };
// Entity pivots: the same few investigative moves wherever an IP / host / user / rule / port / CVE appears (NDR pattern).
setEnt((type, v) => {
  const here = cur(); const add = (k) => () => setF({ [k]: v, tab: here.page === 'security-events' ? (here.f.tab || 'alerts') : undefined });
  if (type === 'ip') return [['Show alerts from this source', () => go('security-events', { src: v, range: '7d' })], ['Show events involving this IP', () => go('security-events', { tab: 'events', q: v, range: '7d' })], ['Threat-intel matches', () => go('threat-intel', { q: v, range: '30d' })]]
    .concat(here.page === 'security-events' ? [['Add to current filters', add('src')]] : []).concat(can('respond') ? [['Request: block this IP…', () => requestResponse('block_ip', v, {})]] : []);
  if (type === 'host') return [['Open host view', () => go('assets', { asset: v })], ['Alerts on this host', () => go('security-events', { asset: v, range: '7d' })], ['Open ports on this host', () => go('ports', { asset: v })], ['File changes on this host', () => go('assets', { asset: v, tab: 'files' })], ['Vulnerabilities on this host', () => go('assets', { asset: v, tab: 'vulns' })]];
  if (type === 'user') return [['Alerts for this user', () => go('security-events', { user: v, range: '7d' })], ['Events mentioning this user', () => go('security-events', { tab: 'events', q: v, range: '7d' })]].concat(here.page === 'security-events' ? [['Add to current filters', add('user')]] : []);
  if (type === 'rule') return [['Alerts for this rule', () => go('security-events', { rule: v, range: '7d' })]].concat(here.page === 'security-events' ? [['Add to current filters', add('rule')]] : []);
  if (type === 'port') return [['Hosts listening on this port', () => go('ports', { port: v })]];
  if (type === 'cve') { const pv = C.cvePivot(v); const nvd = C.nvdUrl(v); return [['Findings for this ' + (C.parseCveParam(v).kind === 'advisory' ? 'advisory' : 'CVE'), () => go(pv.page, pv.params)]].concat(nvd ? [['View on NVD (opens nvd.nist.gov)', () => window.open(nvd, '_blank', 'noopener,noreferrer')]] : []); }
  if (type === 'process') return [['Events mentioning this process', () => go('security-events', { tab: 'events', q: v, range: '7d' })]];
  return [];
});
const SCOPE_LABELS = { severity: 'severity', status: 'status', assignee: 'assignee', rule: 'rule', user: 'user', src: 'source', tactic: 'tactic', family: 'family', type: 'type', ioc_type: 'IOC type', feed: 'feed', verdict: 'assessment', exposure: 'exposure', proto: 'protocol', port: 'port', cve: 'CVE', scope: 'scope', image: 'image', registry: 'registry', state: 'state', namespace: 'namespace', cluster: 'cluster', check: 'check', dir: 'directory', asset: 'host', exploited: 'exploited', allowlisted: 'allowlisted', os: 'OS', source: 'log source', level: 'level', event_id: 'event id' };

// ------------------------------------------------------------------ shell
// replaceChildren stringifies null: drop empty children so conditional blocks render nothing
const put = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false));
function theme() { try { return localStorage.getItem('siem-theme') || 'dark'; } catch { return 'dark'; } }
const railCollapsed = () => { try { return localStorage.getItem('siem-rail') === '1'; } catch { return false; } };
const compact = () => { try { return localStorage.getItem('siem-density') === 'compact'; } catch { return false; } };
function applyDensity(c) { if (c) document.documentElement.setAttribute('data-density', 'compact'); else document.documentElement.removeAttribute('data-density'); try { localStorage.setItem('siem-density', c ? 'compact' : 'comfortable'); } catch { /* optional */ } }
function applyTheme(t) { document.documentElement.setAttribute('data-theme', t); try { localStorage.setItem('siem-theme', t); } catch { /* optional */ } }
applyTheme(theme()); if (compact()) document.documentElement.setAttribute("data-density", "compact");
let STATUS_TIMER = null, CLOCK_TIMER = null;
async function refreshStatus() {
  const chip = document.getElementById('fresh'); if (!chip) return;
  try {
    const d = await api('/meta/status'); const lag = d.lag_s; const lvl = lag > 1800 ? 'bad' : lag > 300 ? 'warn' : 'ok';
    chip.className = 'chip ' + lvl; chip.textContent = lag > 86400 ? 'data: no recent events' : `data: ${lag < 90 ? lag + 's' : Math.round(lag / 60) + 'm'} behind`; chip.title = 'Time since the newest stored event was ingested. Amber > 5 min, red > 30 min.';
    const nb = document.getElementById('navbadge'); if (nb) { nb.textContent = d.new_critical_24h || ''; nb.className = 'badge-n' + (d.new_critical_24h ? '' : ' hidden'); nb.title = d.new_critical_24h + ' untriaged critical alerts (24h)'; }
    const q1 = document.getElementById('qchip'), q2 = document.getElementById('achip');
    q1.className = 'chip ' + (d.new_high_alerts_24h ? (d.new_critical_24h ? 'bad' : 'warn') : 'hidden'); q1.textContent = `${d.new_high_alerts_24h} untriaged high+ (fixed 24h)`; q1.title = 'Platform-wide count over the last 24 hours. It does not follow the time range selected on a page.'; q1.href = href('security-events', { status: 'new', severity: 'high,critical', range: '24h' });
    const need = ME && ME.permissions.includes('approve_response') ? d.pending_approvals : d.awaiting_execution; q2.className = 'chip ' + (need ? 'warn' : 'hidden');
    q2.textContent = ME && ME.permissions.includes('approve_response') ? `${need} response approval${need === 1 ? '' : 's'} pending` : `${need} approved action${need === 1 ? '' : 's'} to execute`; q2.href = href('response', {});
  } catch { chip.className = 'chip bad'; chip.textContent = 'status unavailable'; }
}
let AUTO = (() => { try { return Number(localStorage.getItem('siem-auto') || 0); } catch { return 0; } })(); let AUTO_TIMER = null;
function autoRefresh() {
  clearInterval(AUTO_TIMER); if (!AUTO) return;
  AUTO_TIMER = setInterval(() => { if (document.hidden || document.querySelector('.modal-back, .drawer, .entmenu')) return; for (let i = REFRESH.length - 1; i >= 0; i--) { if (!REFRESH[i].el.isConnected) REFRESH.splice(i, 1); else REFRESH[i].run(); } refreshStatus(); }, AUTO * 1000);
}
function startTimers() {
  autoRefresh();
  clearInterval(STATUS_TIMER); clearInterval(CLOCK_TIMER); STATUS_TIMER = setInterval(refreshStatus, 30000);
  const tick = () => { const c = document.querySelector('.clock'); if (c) c.textContent = clockNow(); }; tick(); CLOCK_TIMER = setInterval(tick, 1000);
}
const LABELS = { ...Object.fromEntries(NAV.flatMap(([, items]) => items)), remediation: 'Guided remediation', incident: 'Incident investigation', process: 'Process tree' };
function shell(content) {
  const { page, f } = cur();
  const eventParent = page === 'event' ? (EV.safeBack(f.back).slice(2).split('?')[0] || (f.index === 'syslogs' ? 'syslogs' : 'discover')) : '';
  const chip = h('a', { class: 'chip', id: 'fresh', href: '#/data-health' }, 'data: …'); const q1 = h('a', { class: 'chip hidden', id: 'qchip' }); const q2 = h('a', { class: 'chip hidden', id: 'achip' }); const clock = h('span', { class: 'clock mono', title: 'Current time in IST. Data is stored in UTC and shown in IST.' });
  const gs = h('div', { class: 'gsearch' }, icon('search'), h('input', { readonly: true, placeholder: 'Search hosts, IPs, rules, pages…', 'aria-label': 'Open search (Ctrl/⌘ K)', onclick: () => palette(), onfocus: (e) => { e.target.blur(); palette(); } }), h('span', { class: 'kbd' }, '⌘K'));
  const crumbs = [h('a', { href: '#/overview' }, LG.BRAND)]; if (page === 'event') { crumbs.push(h('span', { class: 'sep' }, '›'), h('a', { href: EV.backTarget(f).href }, LABELS[eventParent] || 'Threat Hunting'), h('span', { class: 'sep' }, '›'), h('b', {}, { alerts: 'Alert', syslogs: 'System log record', events: 'Event' }[EV.indexOf(f.index)])); } else if (page !== 'overview') { crumbs.push(h('span', { class: 'sep' }, '›')); if (page === 'package') crumbs.push(h('a', { href: '#/hygiene' }, 'IT Hygiene'), h('span', { class: 'sep' }, '›'), h('b', {}, f.name || 'Package')); const lab = LABELS[page] || page; if (page !== 'package') crumbs.push(f.asset ? h('a', { href: '#/' + page }, lab) : h('b', {}, lab)); if (f.asset && page !== 'package') crumbs.push(h('span', { class: 'sep' }, '›'), h('b', {}, HOSTNAME(f.asset))); } else { crumbs.push(h('span', { class: 'sep' }, '›'), h('b', {}, 'Overview')); }
  const toggle = () => { const c = document.querySelector('.shell').classList.toggle('collapsed'); try { localStorage.setItem('siem-rail', c ? '1' : '0'); } catch { /* optional */ } };
  const top = h('header', { class: 'topbar' }, h('button', { class: 'hamb', title: 'Collapse or expand the menu', 'aria-label': 'Toggle menu', onclick: toggle }, icon('menu')), h('a', { class: 'brand', href: '#/overview', title: LG.BRAND }, h('span', { class: 'logo', 'aria-hidden': 'true' }, LG.BRAND.charAt(0))), h('nav', { class: 'crumbs', 'aria-label': 'Breadcrumb' }, crumbs), gs, q1, q2, chip, clock,
    h('button', { class: 'themebtn', title: 'Toggle light / dark theme', 'aria-label': 'Toggle theme', onclick: () => applyTheme(theme() === 'dark' ? 'light' : 'dark') }, '◐'),
    h('select', { 'aria-label': 'Auto-refresh', title: 'Auto-refresh the panels on this page (paused while a drawer or dialog is open)', style: { width: '112px' }, onchange: (e) => { AUTO = Number(e.target.value); try { localStorage.setItem('siem-auto', String(AUTO)); } catch { /* optional */ } autoRefresh(); toast(AUTO ? `Auto-refresh every ${AUTO}s` : 'Auto-refresh off'); } }, [[0, 'Refresh: off'], [30, 'Every 30 s'], [60, 'Every 60 s'], [300, 'Every 5 min']].map(([v, l]) => h('option', { value: v, selected: AUTO === v }, l))),
    h('button', { class: 'themebtn', title: 'Compact table rows (shows more rows on screen)', 'aria-label': 'Compact rows', 'aria-pressed': String(compact()), onclick: (e) => { const on = !compact(); applyDensity(on); e.currentTarget.setAttribute('aria-pressed', String(on)); } }, icon('hosts')),
    h('button', { class: 'themebtn', title: 'Reload data', 'aria-label': 'Reload data', onclick: () => render() }, icon('refresh')),
    h('span', { class: 'who small', title: `${ME.user} (${ME.role})` }, `${ME.user} · ${ROLE_LABEL[ME.role] || ME.role}`),
    ME.builtin ? null : h('button', { class: 'themebtn', title: 'Change your password', 'aria-label': 'Change your password', onclick: () => changePassword() }, icon('key')),
    h('button', { class: 'themebtn', title: 'Sign out', 'aria-label': 'Sign out', onclick: async () => { await api('/auth/logout', { method: 'POST' }); ME = null; render(); } }, icon('logout')));
  setTimeout(() => refreshStatus(), 0);
  const nav = h('nav', { class: 'side', 'aria-label': 'Main' }, h('div', { class: 'navlist' }, NAV.flatMap(([g, items]) => [h('div', { class: 'grp' }, g)].concat(items.filter(([id]) => id !== 'admin' || ME.permissions.includes('admin')).map(([id, label]) => h('a', { href: '#/' + id, 'aria-current': id === (page === 'package' ? 'hygiene' : page === 'event' ? eventParent : page === 'remediation' ? 'vulnerabilities' : page) ? 'page' : null, title: label, 'aria-label': label }, icon(ICON[id] || 'overview'), h('span', { class: 'lbl' }, label), id === 'security-events' ? h('span', { class: 'badge-n hidden', id: 'navbadge' }) : null))))));
  const main = h('main', { id: 'view', tabindex: '-1' }, content);
  app.replaceChildren(h('div', { class: 'shell' + (railCollapsed() ? ' collapsed' : '') }, top, nav, h('div', { class: 'main' }, h('div', { class: 'scrollarea' }, main)))); startTimers();
}
// Command palette: jump to pages, hosts, or search events for an IP / free text (Ctrl/Cmd+K or "/")
function palette() {
  const PAGES_ = NAV.flatMap(([, items]) => items).filter(([id]) => id !== 'admin' || ME.permissions.includes('admin'));
  modal('', (b, close) => {
    const back = b.closest('.modal-back'); const box = b.closest('.modal'); box.className = 'palette'; box.replaceChildren(); let sel = 0, items = [];
    const input = h('input', { placeholder: 'Type a host, IP, rule id, user or page…', 'aria-label': 'Search', autocomplete: 'off' }); const list = h('ul', { role: 'listbox' });
    const build = () => {
      const q = input.value.trim(), ql = q.toLowerCase(); items = [];
      if (q) {
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q) || /^[0-9a-f]*:[0-9a-f:]+$/i.test(q)) items.push(['Search', `Alerts from source ${q}`, '', () => go('security-events', { src: q, range: '7d' })], ['Search', `Threat-intel matches for ${q}`, '', () => go('threat-intel', { q, range: '30d' })]);
        items.push(['Search', `Events matching “${q}”`, 'last 7 days', () => go('security-events', { tab: 'events', q, range: '7d' })], ['Search', `Alerts matching “${q}”`, 'last 7 days', () => go('security-events', { q, range: '7d' })]);
        if (/^(wazuh-)?\d{3,6}$|^sx-/.test(q)) items.push(['Search', `Alerts for rule ${q}`, '', () => go('security-events', { rule: q.startsWith('sx-') ? q : 'wazuh-' + q.replace('wazuh-', ''), range: '7d' })]);
        ASSETS.filter((a) => a.asset_id && `${a.hostname} ${a.asset_id}`.toLowerCase().includes(ql)).slice(0, 6).forEach((a) => items.push(['Hosts', a.hostname || a.asset_id, a.asset_id, () => go('assets', { asset: a.asset_id })]));
      }
      PAGES_.filter(([, l]) => !ql || l.toLowerCase().includes(ql)).forEach(([id, l]) => items.push(['Go to', l, '', () => go(id)]));
      sel = Math.min(sel, items.length - 1); draw();
    };
    const run = (i) => { close(); items[i][3](); };
    const draw = () => { let g = ''; list.replaceChildren(...items.flatMap((it, i) => { const out = []; if (it[0] !== g) { g = it[0]; out.push(h('li', { class: 'g' }, g)); } out.push(h('li', {}, h('button', { role: 'option', 'aria-selected': i === sel ? 'true' : 'false', onclick: () => run(i), onmousemove: () => { sel = i; draw(); } }, it[1], h('span', { class: 'sub' }, it[2])))); return out; })); };
    input.addEventListener('input', () => { sel = 0; build(); });
    input.addEventListener('keydown', (e) => { if (e.key === 'ArrowDown') { sel = Math.min(sel + 1, items.length - 1); draw(); e.preventDefault(); } else if (e.key === 'ArrowUp') { sel = Math.max(sel - 1, 0); draw(); e.preventDefault(); } else if (e.key === 'Enter' && items[sel]) run(sel); });
    box.append(input, list); build(); input.focus();
  });
}
document.addEventListener('keydown', (e) => { if (ME && !LG.mustChange(ME) && ((e.key === 'k' && (e.metaKey || e.ctrlKey)) || (e.key === '/' && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)))) { e.preventDefault(); palette(); } });
function head(title, sub, actions) { return h('header', { class: 'top' }, h('div', {}, h('h2', {}, title), sub ? h('p', {}, sub) : null), actions || null); }
const drill = (page, f) => (e) => { e && e.preventDefault && e.preventDefault(); go(page, f); };
const tabsBar = (f, tabs, key = 'tab') => h('div', { class: 'tabs', role: 'tablist' }, tabs.map(([id, label]) => h('button', { role: 'tab', 'aria-selected': (f[key] || tabs[0][0]) === id ? 'true' : 'false', onclick: () => setF({ [key]: id, sort: '', order: '' }) }, label)));
const sortOf = (f, def) => ({ col: f.sort || def, dir: f.order || 'desc' });
const onSort = (f) => (col) => setF({ sort: col, order: f.sort === col && f.order !== 'asc' ? 'asc' : 'desc' });
const timeSel = (f) => (a, b) => setF({ from: a, to: b, range: '', asof: '' });

// ------------------------------------------------------------------ login
let LOGIN_NOTE = '';                                              // a one-time message for the sign-in screen (after a forced password change)
// The card both screens share: logo tile, product name, tagline, a few plain lines, a rule (the layout of the NDR console's sign-in).
const loginBrand = (heading) => [
  h('div', { class: 'login-brand' }, h('span', { class: 'login-logo', 'aria-hidden': 'true' }, icon('vuln')), h('div', {}, heading, h('div', { class: 'login-tag' }, LG.TAGLINE))),
  h('div', { class: 'login-lines' }, LG.LINES.map((l) => h('p', {}, l))), h('hr', { class: 'login-rule' })];
function loginView() {
  const err = h('div', { class: 'state err', id: 'login-err', role: 'alert', 'aria-live': 'assertive' });
  const u = h('input', { id: 'u', name: 'username', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: true, maxlength: 64, 'aria-describedby': 'login-err' });
  const p = h('input', { id: 'p', name: 'password', type: 'password', autocomplete: 'current-password', required: true, maxlength: 256, 'aria-describedby': 'login-err' });
  const go1 = h('button', { class: 'primary login-go', type: 'submit', disabled: true }, 'Sign in');
  const ready = () => { go1.disabled = !(u.value.trim() && p.value); }; u.addEventListener('input', ready); p.addEventListener('input', ready);       // pale and inactive until both fields have something, as in the NDR console
  const note = LOGIN_NOTE; LOGIN_NOTE = '';
  const form = h('form', { class: 'login', 'aria-labelledby': 'login-title', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = ''; go1.disabled = true; go1.textContent = 'Signing in…';
    try { ME = await api('/auth/login', { method: 'POST', body: { username: u.value, password: p.value } }); p.value = ''; await boot(); }
    catch (x) { err.textContent = x.message; go1.textContent = 'Sign in'; ready(); p.select(); }
  } }, loginBrand(h('h1', { id: 'login-title' }, LG.BRAND)), note ? h('div', { class: 'notice', role: 'status' }, note) : null,
  h('label', { for: 'u' }, 'Login ID'), u, h('label', { for: 'p' }, 'Password'), p, go1, err, h('p', { class: 'login-foot' }, LG.FOOTER));
  app.replaceChildren(h('main', { class: 'login-page' }, form)); u.focus();
}
// First sign-in: an administrator set this password, so the person must choose their own before anything else. This replaces the whole page (no navigation, no menu, no search), whatever URL
// was opened; the server independently refuses every other request (auth.js passwordGate). A failed change leaves the person here with the reason.
function forcedChangeView() {
  const err = h('div', { class: 'state err', id: 'pc-err', role: 'alert', 'aria-live': 'assertive' });
  const field = (id, ac, label) => { const inp = h('input', { id, type: 'password', autocomplete: ac, required: true, maxlength: 256, 'aria-describedby': 'pc-policy pc-err' }); return { inp, row: [h('label', { for: id }, label), inp] }; };
  const cur = field('pc-cur', 'current-password', 'Current password (the one you were given)'), n1 = field('pc-new', 'new-password', 'New password'), n2 = field('pc-new2', 'new-password', 'Repeat new password');
  const show = h('input', { type: 'checkbox', id: 'pc-show', onchange: (e) => { for (const f of [cur, n1, n2]) f.inp.type = e.target.checked ? 'text' : 'password'; } });
  const go1 = h('button', { class: 'primary login-go', type: 'submit' }, 'Set new password');
  const out = h('button', { type: 'button', onclick: async () => { try { await api('/auth/logout', { method: 'POST' }); } catch { /* the cookie is cleared either way */ } ME = null; render(); } }, 'Sign out');
  const form = h('form', { class: 'login', 'aria-labelledby': 'pc-title', onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    const bad = LG.checkChange({ current: cur.inp.value, password: n1.inp.value, confirm: n2.inp.value }, ME && ME.user); if (bad) { err.textContent = bad; (bad.startsWith('Enter the password') ? cur : n1).inp.focus(); return; }
    go1.disabled = true; go1.textContent = 'Saving…';
    try { await api('/auth/password', { method: 'POST', body: { current: cur.inp.value, password: n1.inp.value } }); for (const f of [cur, n1, n2]) f.inp.value = ''; ME = null; LOGIN_NOTE = LG.PASSWORD_CHANGED; render(); }
    catch (x) {
      if (x.status === 401) return;                              // the session ended: api() already sent us to the sign-in screen
      err.textContent = x.message || 'The password could not be changed.'; n1.inp.value = ''; n2.inp.value = ''; go1.disabled = false; go1.textContent = 'Set new password'; (x.status === 403 ? cur : n1).inp.focus();
    }
  } }, loginBrand(h('div', { class: 'login-name' }, LG.BRAND)), h('h1', { id: 'pc-title' }, LG.CHANGE_TITLE), h('p', { class: 'muted' }, ME ? `Signed in as ${ME.user}. ${LG.CHANGE_LEAD}` : LG.CHANGE_LEAD), cur.row, n1.row, n2.row, h('p', { class: 'muted small', id: 'pc-policy' }, LG.POLICY),
  h('label', { class: 'row small', for: 'pc-show' }, show, 'Show passwords'), err, h('div', { class: 'row' }, go1, out), h('p', { class: 'login-foot' }, LG.FOOTER));
  app.replaceChildren(h('main', { class: 'login-page' }, form)); cur.inp.focus();
}

// ------------------------------------------------------------------ overview
const SEVCOL = (i) => `var(--${{ critical: 'crit', high: 'high', medium: 'med', low: 'low' }[i.k] || 'c1'})`;
const SEVORDER = ['critical', 'high', 'medium', 'low'];
function securityTrends(f) {
  const out = h('div', {}); const R = { range: f.range, from: f.from, to: f.to, demo: f.demo };
  const stats = h('div', {});
  const B = {}; ['heat', 'fam', 'vol', 'score'].forEach((k) => { B[k] = h('div', {}); });
  out.append(h('p', { class: 'muted small' }, 'Trends use the time range, asset and demo-data filters only. Severity and search apply to the Alerts and All events tabs.'), stats,
    h('div', { class: 'grid g2' }, panel('ov.heat', 'Alert activity by weekday × hour (UTC)', B.heat), panel('ov.volume', 'Event volume by severity', B.vol)),
    h('div', { class: 'grid g2' }, panel('ov.fam', 'Events by source', B.fam), panel('se.exposure', 'Exposure score (uncalibrated heuristic)', B.score)));
  section(stats, () => api('/dashboards/overview' + qs(common(f))), (d) => {
    const k = d.kpis; const al = d.alertVolume || []; const bucketTot = (band) => { const m = {}; al.filter((r) => !band || r.band === band).forEach((r) => { m[r.t] = (m[r.t] || 0) + Number(r.n); }); return Object.keys(m).sort().map((t) => m[t]); };
    B.heat.replaceChildren(heatmap(d.heat) || empty('No alerts in this range.'));
    B.vol.replaceChildren(stackedBars(d.volume, { bucket: d.range.bucket, onSelect: timeSel(f) }) || empty('No events in this range.'));
    B.fam.replaceChildren(donut(d.families, { onClick: (i) => go('security-events', { ...R, tab: 'events', family: i.k }), pie: true }) || empty('No events.'));
    const sc = Math.min(100, Math.round(Math.min(40, 8 * Number(k.critical_alerts) ** 0.5 * (Number(k.critical_alerts) ? 1 : 0)) + Math.min(25, 5 * Number(k.high_alerts) ** 0.5) + Math.min(25, 4 * Number((d.vulnBySeverity.find((x) => x.k === 'critical') || {}).n || 0) ** 0.5) + Math.min(10, 2 * Number(k.ioc) ** 0.5)));
    B.score.replaceChildren(h('div', {}, gauge(sc, { label: 'exposure (heuristic)' }), h('div', { class: 'muted small' }, 'Heuristic from critical and high alerts, critical CVEs and IOC matches. Not a calibrated risk score.')));
    const pv = d.previous || {}; const span = d.range ? Math.round((Date.parse(d.range.to.replace(' ', 'T') + 'Z') - Date.parse(d.range.from.replace(' ', 'T') + 'Z')) / 3600000) : 24; const plabel = span >= 48 ? `prev ${Math.round(span / 24)}d` : `prev ${span}h`;
    // A comparison is only meaningful if the previous window is fully covered by stored data.
    const covered = d.data_since && d.previous_from && Date.parse(String(d.previous_from).replace(' ', 'T') + 'Z') >= Date.parse(String(d.data_since).replace(' ', 'T') + 'Z') - 3600000;
    const dl = (cur, prev, upBad = true) => { if (!covered) return h('span', { class: 'delta', title: 'Stored data starts ' + ftime(d.data_since) + ', after the start of the previous window' }, 'no full baseline yet'); cur = Number(cur); prev = Number(prev); if (!Number.isFinite(prev) || (!prev && !cur)) return h('span', { class: 'delta' }, `no change vs ${plabel}`); if (!prev) return h('span', { class: 'delta ' + (upBad ? 'hot' : '') }, `new vs ${plabel} (0)`);
      const p = ((cur - prev) / prev) * 100; return h('span', { class: 'delta ' + (upBad && p > 25 ? 'hot' : '') }, `${p > 0 ? '▲' : p < 0 ? '▼' : '='} ${Math.abs(p) < 1 ? '<1' : Math.round(Math.abs(p))}% vs ${plabel} (${num(prev)})`); };
    const cell = (label, value, o) => stat(label, value, o);
    return h('div', { class: 'stats' },
      cell('Total alerts', Number(k.alerts), { sub: h('span', {}, `${k.critical_alerts} critical · ${k.high_alerts} high`, h('br'), dl(k.alerts, pv.alerts)), href: href('security-events', R), tone: Number(k.critical_alerts) ? 'crit' : 'info', icon: '⚠', spark: sparkline(bucketTot(), { color: 'var(--c1)' }) }),
      cell('Critical alerts', Number(k.critical_alerts), { sub: dl(k.critical_alerts, pv.critical_alerts), href: href('security-events', { ...R, severity: 'critical' }), tone: Number(k.critical_alerts) ? 'crit' : 'ok', icon: '✖', spark: sparkline(bucketTot('critical'), { color: 'var(--crit)' }) }),
      cell('High alerts', Number(k.high_alerts), { sub: dl(k.high_alerts, pv.high_alerts), href: href('security-events', { ...R, severity: 'high' }), tone: Number(k.high_alerts) ? 'high' : 'ok', icon: '▲', spark: sparkline(bucketTot('high'), { color: 'var(--high)' }) }),
      cell('Events', Number(k.events), { sub: dl(k.events, pv.events, false), href: href('security-events', { ...R, tab: 'events' }), tone: 'info', icon: '≣' }),
      cell('IOC matches', Number(k.ioc), { sub: h('span', {}, 'distinct indicators', h('br'), dl(k.ioc, pv.ioc)), href: href('threat-intel', R), tone: Number(k.ioc) ? 'high' : 'ok', icon: '☣' }),
      cell('FIM changes', Number(k.fim_changes), { sub: dl(k.fim_changes, pv.fim_changes), href: href('fim', R), tone: 'med', icon: '▤' }),
      cell('Config risks', Number(k.risks), { href: href('sca'), tone: 'med', icon: '▣' }),
      cell('Agents / assets', Number(k.assets), { sub: `${k.assets_active_7d} active (7d)`, href: href('assets'), tone: 'ok', icon: '▥' }));
  });
  return out;
}

// Evidence class (NDR labels what kind of claim a result is): observed fact vs fixed rule vs feed match
const evClass = (x) => (x.source === 'ueba' ? h('span', { class: 'evclass intel', title: 'UEBA anomaly, unconfirmed: this entity\'s behaviour differs from its own history. Not a rule match and not evidence of compromise.' }, 'UEBA anomaly') : x.source === 'ai-detector' ? h('span', { class: 'evclass intel', title: 'AI-generated and unconfirmed: a statistical comparison with the host\'s own history plus a language-model judgement. Not a rule match.' }, 'AI-generated') : x.source === 'ioc' ? h('span', { class: 'evclass intel', title: 'Matched an indicator from a threat-intel feed' }, 'threat intel') : x.source === 'native' ? h('span', { class: 'evclass rule', title: 'Fixed KAVACH detection logic applied to observed events' }, 'native rule') : x.source === 'wazuh-ruleset' ? h('span', { class: 'evclass rule', title: 'Wazuh ruleset (v4.14) evaluated by the KAVACH rule engine' }, 'wazuh rule') : h('span', { class: 'evclass observed', title: 'Observed directly in the data' }, x.source || 'observed'));

// ------------------------------------------------------------------ Home overview (Wazuh "Overview" page layout, real data only)
const SEVTC = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)' };
/** where else to go from here: each overview page says what it is for and points to the others */
const purposeLinks = (list) => h('nav', { class: 'purpose', 'aria-label': 'Related pages' }, list.map(([label, to]) => h('a', { href: to }, label + ' ›')));
function wsec(title, desc) { return h('div', { class: 'wz-sec' }, h('div', {}, h('h2', {}, title), desc ? h('p', {}, desc) : null)); }
function wcard(id, title, caption, link, body) { return panel(id, h('span', { class: 'wg-title' }, title, caption ? h('span', { class: 'wg-cap' }, caption) : null), body, link ? h('a', { class: 'wg-link', href: link[1] }, link[0] + ' ›') : null); }
function overview(f) {
  const out = h('div', {}); const R = { range: f.range, from: f.from, to: f.to, demo: f.demo }; const cap = (f.from ? 'Custom range' : ({ '15m': 'Last 15 minutes', '1h': 'Last hour', '6h': 'Last 6 hours', '24h': 'Last 24 hours', '7d': 'Last 7 days', '30d': 'Last 30 days', '90d': 'Last 90 days' }[f.range || '24h']));
  const B = {}; ['fleet', 'find', 'tact', 'svc', 'cfg', 'intel', 'fim', 'rules', 'pkgs', 'hyg', 'comp'].forEach((k) => { B[k] = h('div', {}, loading()); }); const holder = h('div', {});
  out.append(head('Overview', 'Posture at a glance: what is covered and where the findings are.', h('button', { onclick: () => palette() }, icon('search'), 'Quick access ', h('span', { class: 'kbd' }, '⌘K'))),
    toolbar(f, { search: false, noAsset: true }), purposeLinks([['What needs attention now', href('soc')], ['Search and triage alerts', href('security-events', R)], ['Alert trends', href('security-events', { ...R, tab: 'trends' })], ['Is the data arriving?', href('data-health')]]), holder,
    h('div', { class: 'grid g2 even' }, wcard('wh.fleet', 'Agents by status', null, ['Hosts', href('assets')], B.fleet), wcard('wh.findings', 'Findings', cap, ['Security Events', href('security-events', R)], B.find)),
    h('div', { class: 'grid g2 even' }, wcard('wh.tactics', 'MITRE ATT&CK tactics', cap, ['Security Events', href('security-events', R)], B.tact), wcard('wh.services', 'Top listening services', 'exposed beyond localhost', ['Network Ports', href('ports')], B.svc)),
    wsec('Endpoint security', 'Configuration, threat-intelligence matches and file integrity across monitored assets.'),
    h('div', { class: 'grid g3x even' }, wcard('wh.config', 'Configuration assessment', 'Docker & Kubernetes', ['Configuration Assessment', href('sca')], B.cfg), wcard('wh.intel', 'Threat intelligence matches', cap, ['Threat Intelligence', href('threat-intel', R)], B.intel), wcard('wh.fim', 'File integrity: top files', cap, ['Integrity Monitoring', href('fim', R)], B.fim)),
    wsec('Threat hunting', 'Most frequent detections and the software behind open vulnerabilities.'),
    h('div', { class: 'grid g2 even' }, wcard('wh.rules', 'Top rules', cap, ['Security Events', href('security-events', R)], B.rules), wcard('wh.packages', 'Vulnerable packages', 'active findings', ['Vulnerabilities', href('vulnerabilities')], B.pkgs)),
    wsec('Security operations', 'Inventory hygiene and regulatory-framework coverage of detections.'),
    h('div', { class: 'grid g2 even' }, wcard('wh.hygiene', 'IT hygiene', null, ['IT Hygiene', href('hygiene')], B.hyg), wcard('wh.compliance', 'Regulatory compliance', cap, ['Regulatory Compliance', href('compliance', R)], B.comp)));
  const tile = (n, k, href_) => h('button', { class: 'tile', onclick: () => { location.hash = href_; } }, h('span', { class: 'n' }, num(n)), h('span', { class: 'k' }, k));
  section(holder, () => api('/dashboards/home' + qs(common(f))), (d) => {
    const fl = ['online', 'stale', 'offline'].map((k) => ({ k, n: Number((d.fleet.find((x) => x.k === k) || {}).n || 0) })); const total = fl.reduce((a, x) => a + x.n, 0);
    B.fleet.replaceChildren(total ? h('div', {}, donut(fl, { colorFn: (i) => ({ online: 'var(--ok)', stale: 'var(--sev-medium)', offline: 'var(--sev-critical)' }[i.k]), center: { value: num(total), label: 'agents' }, onClick: () => go('assets') }), h('div', { class: 'row small', style: { justifyContent: 'center', marginTop: '8px' } }, h('a', { href: href('admin', { tab: 'agents' }) }, 'Deploy a new agent ›'))) : empty('No agents enrolled yet.', 'Create an enrollment token under Admin › Agents, then install the agent.'));
    const sv = Object.fromEntries(d.severity.map((x) => [x.k, Number(x.n)]));
    B.find.replaceChildren(h('div', { class: 'sevtiles' }, ['critical', 'high', 'medium', 'low'].map((k) => { const b = h('button', { class: 'sevtile', title: `Click to see alerts: ${k}`, onclick: () => go('security-events', { ...R, severity: k }) }, h('span', { class: 'n' }, num(sv[k] || 0)), h('span', { class: 'k' }, k)); b.style.setProperty('--tc', SEVTC[k]); return b; })));
    B.tact.replaceChildren(barList(d.tactics, { onClick: (i) => go('security-events', { ...R, tactic: i.k }) }) || empty('No ATT&CK-mapped alerts in this range.'));
    B.svc.replaceChildren(d.services.length ? table([{ label: 'Port', render: (x) => h('span', { class: 'nowrap' }, ent('port', x.port), h('span', { class: 'mono dim' }, '/' + x.proto)) }, { label: 'Service', key: 'service' }, { label: 'Hosts', key: 'hosts' }, { label: 'Assessment', render: (x) => vBadge(x.verdict) }], d.services, { onRow: (x) => go('ports', { port: x.port }) }) : empty('No exposed listeners reported.', 'Agents report listeners with each process snapshot.'));
    const sevRows = (o) => ['critical', 'high', 'medium', 'low'].map((k) => [k, o[k] || 0]);
    const cfg = (label, o, tabq) => h('div', {}, h('div', { class: 'small dim' }, label), h('div', { class: 'row', style: { gap: '6px', margin: '4px 0 10px' } }, sevRows(o).map(([k, n]) => h('button', { class: 'badge b-' + k, style: { cursor: 'pointer', border: 0 }, onClick: null, onclick: () => go(tabq, { tab: 'risks', severity: k }) }, `${k} ${num(n)}`))));
    const none = !Object.keys(d.configRisks.container).length && !Object.keys(d.configRisks.kubernetes).length;
    B.cfg.replaceChildren(none ? empty('No configuration risks recorded.', 'Enable the docker or kubernetes collector.') : h('div', {}, cfg('Docker containers (CIS Docker)', d.configRisks.container, 'containers'), cfg('Kubernetes (Pod Security / RBAC)', d.configRisks.kubernetes, 'kubernetes')));
    const types = Object.fromEntries(d.ioc.map((x) => [x.k, x])); const stale = d.feeds.filter((x) => Number(x.age_days) > 7);
    B.intel.replaceChildren(h('div', {}, h('div', { class: 'tilebox' }, h('div', { class: 'tilegrid n3' }, ['ip', 'domain', 'hash'].map((k) => tile((types[k] || {}).indicators || 0, `${k} indicators matched`, href('threat-intel', { ...R, ioc_type: k }))))),
      h('div', { class: 'rows', style: { marginTop: '10px' } }, d.feeds.length ? d.feeds.map((x) => h('div', { class: 'rowline' }, h('span', {}, x.feed, h('span', { class: 'dim small' }, ` · ${num(x.indicators)} indicators`)), h('span', { class: 'badge ' + (Number(x.age_days) > 7 ? 'b-high' : 'b-ok') }, Number(x.age_days) > 7 ? `stale · ${x.age_days}d` : `fresh · ${x.age_days}d`))) : h('div', { class: 'muted small' }, 'No threat-intel feed loaded.'), stale.length ? h('div', { class: 'small', style: { color: 'var(--sev-high)' } }, `${stale.length} feed(s) older than 7 days`) : null)));
    B.fim.replaceChildren(d.fim.length ? table([{ label: 'File', render: (x) => h('span', { class: 'mono' }, x.path) }, { label: 'Changes', key: 'n' }, { label: 'Hosts', key: 'assets' }, { label: 'Last', render: (x) => ago(x.last) }], d.fim, { onRow: (x) => go('fim', { ...R, q: x.path }) }) : empty('No file changes in this range.', 'Baseline events are not counted as changes.'));
    B.rules.replaceChildren(d.rules.length ? table([{ label: 'Rule', render: (x) => ent('rule', x.rule_id) }, { label: 'Description', key: 'description' }, { label: 'Level', render: (x) => levelBadge(x.level) }, { label: 'Alerts', key: 'n' }, { label: 'Hosts', key: 'assets' }], d.rules, { onRow: (x) => go('security-events', { ...R, rule: x.rule_id }) }) : empty('No rules fired in this range.'));
    B.pkgs.replaceChildren(d.packages.length ? table([{ label: 'Package', render: (x) => h('b', {}, x.package) }, { label: 'Findings', key: 'n' }, { label: 'Hosts', key: 'assets' }, { label: 'Max CVSS', key: 'cvss' }, { label: 'Exploited', render: (x) => (Number(x.exploited) ? h('span', { class: 'badge b-high' }, x.exploited + ' known') : '—') }], d.packages, { onRow: (x) => go('vulnerabilities', { q: x.package }) }) : empty('No active vulnerabilities.', 'Findings appear after an inventory scan.'));
    const hy = d.hygiene; B.hyg.replaceChildren(h('div', { class: 'tilebox' }, h('div', { class: 'tilegrid n5' }, tile(hy.hosts, 'Hosts / agents', href('assets')), tile(hy.packages, 'Distinct packages', href('hygiene', { tab: 'software' })), tile(hy.processes, 'Running processes', href('hygiene', { tab: 'processes' })), tile(hy.containers, 'Containers', href('containers')), tile(d.risky_listeners, 'Risky exposed listeners', href('ports', { verdict: 'risky' })))));
    B.comp.replaceChildren(d.compliance.length ? h('div', {}, h('div', { class: 'badges' }, d.compliance.map((x) => h('button', { class: 'cbadge', title: 'Alerts whose rule maps to ' + x.k, onclick: () => go('compliance', { ...R, framework: complianceId(x.k) }) }, x.k, h('b', {}, num(x.n))))), h('p', { class: 'muted small' }, 'Counts alerts mapped to each framework (Wazuh rule groups). This is detection coverage, not a pass/fail audit.')) : empty('No alerts with framework mappings.', 'Wazuh rules map to PCI DSS, GDPR, HIPAA, NIST 800-53 and TSC.'));
    return h('span', {});
  });
  return out;
}

// ------------------------------------------------------------------ security events
function securityEvents(f) {
  const out = h('div', {}); const c = { ...common(f), severity: f.severity, q: f.q, rule: f.rule, user: f.user, src: f.src };
  const sevSel = h('label', {}, 'Severity', h('select', { 'aria-label': 'severity', onchange: (e) => setF({ severity: e.target.value }) }, [['', 'Any'], ['critical', 'Critical'], ['high,critical', 'High+'], ['medium', 'Medium'], ['low', 'Low']].map(([v, l]) => h('option', { value: v, selected: (f.severity || '') === v }, l))));
  out.append(head('Security Events', 'Search, triage and analyse alerts and events. Detections come from the Wazuh ruleset and native rules; AI output lives in AI Analysis.'), toolbar(f, { extra: [sevSel], searchHint: 'message, rule, log…' }));
  const chips = ['rule', 'user', 'src', 'tactic'].filter((k) => f[k]).map((k) => h('button', { title: 'Remove filter', onclick: () => setF({ [k]: '' }) }, `${k}: ${f[k]} ✕`));
  if (chips.length) out.append(h('div', { class: 'row' }, chips));
  const tab = f.tab || 'alerts';
  if (tab === 'alerts') {
    const Q = [['', 'All', {}], ['new', 'Untriaged', { status: 'new' }], ['hc', 'High + critical', { severity: 'high,critical' }], ['mine', 'Assigned to me', { assignee: 'me' }], ['none', 'Unassigned', { assignee: 'none' }], ['esc', 'Escalated', { status: 'escalated' }]];
    const act = (qq) => (qq[0] === '' ? !f.status && !f.assignee && !f.severity : Object.entries(qq[2]).every(([k, v]) => (f[k] || '') === v));
    out.append(h('div', { class: 'queues', role: 'group', 'aria-label': 'Alert queues' }, Q.map((qq) => h('button', { class: 'qbtn', 'aria-pressed': act(qq) ? 'true' : 'false', onclick: () => setF({ status: '', assignee: '', severity: '', ...qq[2] }) }, qq[1]))));
  }
  out.append(tabsBar(f, [['alerts', 'Alerts'], ['events', 'All events'], ['trends', 'Trends'], ['investigations', 'Investigations']]));
  const body = h('div', {}); out.append(body);
  if (tab === 'alerts') {
    const top = h('div', { class: 'grid se-grid' }), kp = h('div', {}), list = h('div', {});
    body.append(kp, h('div', { class: 'se-wrap' }, top), panel('se.alerts', 'Alerts', list, h('select', { 'aria-label': 'Status', onchange: (e) => setF({ status: e.target.value }) }, [['', 'Any status'], ['new', 'New'], ['investigating', 'Investigating'], ['escalated', 'Escalated'], ['false_positive', 'False positive'], ['resolved', 'Resolved']].map(([v, l]) => h('option', { value: v, selected: (f.status || '') === v }, l)))));
    const v = h('div', {}), r = h('div', {}), t = h('div', { class: 'mid' }), a = h('div', { class: 'se-ent' }), u = h('div', {});
    const sv = h('div', { class: 'mid' }); top.append(panel('se.volume', 'Alert & event volume', v), panel('se.sev', 'Alerts by severity', sv), panel('se.rules', 'Top rules', r), panel('se.tactics', 'MITRE ATT&CK tactics', t), panel('se.assets', 'Affected assets · users · sources', a));
    section(kp, () => api('/dashboards/security-events' + qs(c)), (d) => {
      v.replaceChildren(lineChart(d.alerts, { bucket: d.range.bucket, order: ['low', 'medium', 'high', 'critical'], onSelect: timeSel(f) }) || empty('No alerts match.', 'Widen the range or clear filters.'));
      sv.replaceChildren(donut(sumBy(d.alerts, SEVORDER), { colorFn: SEVCOL, onClick: (i) => setF({ severity: i.k }) }) || empty('No alerts.'));
      r.replaceChildren(barList(d.rules, { onClick: (i) => setF({ rule: i.k }), colorFn: (i) => `var(--${{ critical: 'crit', high: 'high', medium: 'med', low: 'low' }[band(i.level)]})` }) || empty('No rules fired.'));
      t.replaceChildren(donut(d.tactics, { onClick: (i) => setF({ tactic: i.k }), center: { value: String(d.tactics.length), label: 'tactics' } }) || empty('No ATT&CK-mapped alerts.'));
      const group = (title, body) => h('section', {}, h('h4', { class: 'muted' }, title), body || h('div', { class: 'muted' }, '—'));
      a.replaceChildren(h('div', { class: 'se-cols' }, group('Assets', barList(d.assets, { onClick: (i) => go('assets', { asset: i.k }) })), group('Users', barList(d.users, { onClick: (i) => setF({ user: i.k }) })), group('Source IPs', barList(d.srcs, { onClick: (i) => setF({ src: i.k }) }))));
      const k = d.kpis; return h('div', { class: 'kpis' }, kpi('Alerts', Number(k.alerts)), kpi('Critical', Number(k.critical), null, null, k.critical ? 'b-critical' : ''), kpi('High', Number(k.high)), kpi('Assets affected', Number(k.assets)), kpi('Events in range', Number(k.events)));
    });
    const lp = { ...c, tactic: f.tactic, status: f.status, assignee: f.assignee, sort: f.sort, order: f.order, limit: f.limit || 25, offset: f.offset };
    const sel = new Set(); const bar = h('div', { class: 'bulk hidden' });
    const drawBar = () => {
      bar.className = 'bulk' + (sel.size ? '' : ' hidden');
      const st = h('select', { 'aria-label': 'Set status for selected' }, ['investigating', 'escalated', 'false_positive', 'resolved'].map((x) => h('option', { value: x }, x.replace('_', ' '))));
      const apply = async (patch, label) => {
        const ids = [...sel]; const run = async () => { let ok = 0; for (const id of ids) { try { await api(`/alerts/${encodeURIComponent(id)}/status`, { method: 'POST', body: patch }); ok++; } catch { /* reported below */ } } toast(`${label}: ${ok} of ${ids.length} updated`); render(); };
        if (ids.length > 10 || patch.status === 'false_positive' || patch.status === 'resolved') modal('Confirm bulk change', (b, close) => { put(b, h('p', {}, `${label} on ${ids.length} alert${ids.length === 1 ? '' : 's'}. Each change is audit-logged under your name.`), h('div', { class: 'row' }, h('button', { class: 'primary', onclick: () => { close(); run(); } }, 'Apply'), h('button', { onclick: close }, 'Cancel'))); });
        else run();
      };
      bar.replaceChildren(h('b', {}, `${sel.size} selected`), st, h('button', { class: 'primary', onclick: () => apply({ status: st.value }, 'Set ' + st.value.replace('_', ' ')) }, 'Apply status'), h('button', { onclick: () => apply({ status: 'investigating', assignee: ME.user }, 'Assign to me') }, 'Assign to me'), h('button', { onclick: () => { sel.clear(); drawBar(); document.querySelectorAll('.rowsel').forEach((x) => { x.checked = false; }); } }, 'Clear'));
    };
    const techs = (x) => (x.mitre_ids || []).slice(0, 3).map((t) => h('a', { class: 'tag tech', href: 'https://attack.mitre.org/techniques/' + t.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer', title: 'Open ATT&CK technique ' + t, onclick: (e) => e.stopPropagation() }, t));
    list.replaceChildren(bar); const box = h('div', {}); list.append(box);
    section(box, () => api('/alerts' + qs(lp)), (d) => d.rows.length ? h('div', {}, table([
      { label: '', render: (x) => h('input', { type: 'checkbox', class: 'rowsel', 'aria-label': 'Select alert', onclick: (e) => e.stopPropagation(), onchange: (e) => { e.target.checked ? sel.add(x.alert_id) : sel.delete(x.alert_id); drawBar(); } }) },
      { label: 'Time', sort: 'ts', render: (x) => h('span', { class: 'nowrap' }, ftime(x.ts)) }, { label: 'Severity', sort: 'level', render: (x) => levelBadge(x.level) },
      { label: 'Detection', sort: 'rule_id', render: (x) => h('div', {}, h('div', {}, x.description, ' ', demoTag(x)), h('div', { class: 'muted small row', style: { gap: '6px' } }, ent('rule', x.rule_id), evClass(x))) },
      { label: 'ATT&CK', render: (x) => h('div', {}, techs(x), (x.mitre_tactics || []).length ? h('div', { class: 'muted small' }, x.mitre_tactics.join(', ')) : null) },
      { label: 'Asset', sort: 'asset_id', render: (x) => ent('host', x.asset_id, x.hostname || x.asset_id) }, { label: 'User / source', render: (x) => h('div', {}, x.user ? ent('user', x.user) : '', x.src_ip ? h('div', {}, ent('ip', x.src_ip)) : null) },
      { label: 'Status', sort: 'status', render: (x) => h('div', {}, h('span', { class: 'badge ' + ({ new: 'b-high', investigating: 'b-low', escalated: 'b-critical', resolved: 'b-ok', false_positive: 'b-muted' }[x.status] || 'b-muted') }, x.status.replace('_', ' ')), x.assignee ? h('div', { class: 'muted small' }, x.assignee) : null) }],
      d.rows, { onRow: (x) => alertDrawer(x.alert_id), sort: sortOf(f, 'ts'), onSort: onSort(f), rowClass: (x) => 'sev-' + band(x.level) }), h('div', { class: 'row export-row' }, exportButton('/alerts', lp)), pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }), (n) => setF({ limit: String(n) }))) : null, 'No alerts match the current filters. Try widening the time range, or clear a queue filter above.');
  } else if (tab === 'events') {
    const list = h('div', {}); body.append(panel('se.events', 'Event search', list));
    section(list, () => api('/events' + qs({ ...c, asof: f.asof, family: f.family, limit: f.limit || 50, offset: f.offset, sort: f.sort, order: f.order })).then((d) => { noteWindow(d.as_of); setTimeout(restorePosition, 0); return d; }), (d) => d.rows.length ? h('div', {}, h('div', { class: 'res-head' }, h('b', { class: 'res-scope' }, EV.resultSummary(d.total, d.offset, d.rows.length, 'events', f.order).replace(/, (newest|oldest) first$/, '')), h('span', { class: 'muted small' }, 'The filters above apply. Open a message to see the whole event; click a column title to sort.')), fitTable([
      fit('ts', { label: 'Time', keep: true, sort: 'ts', render: (x) => ftime(x.ts) }), fit('severity', { label: 'Severity', keep: true, sort: 'severity', render: (x) => x.severity ? levelBadge(x.severity) : h('span', { class: 'muted' }, '0') }),
      fit('hostname', { label: 'Host', prio: 1, sort: 'asset_id', render: (x) => ent('host', x.asset_id, x.hostname) }), fit('message', { label: 'Log message', flex: true, render: (x) => h('span', {}, msgLink(x), ' ', demoTag(x)) }),
      fit('family', { label: 'Event type', prio: 2, sort: 'family', render: (x) => x.family }), fit('rule_description', { label: 'Rule', prio: 3, render: (x) => x.rule_description || '' })], d.rows, { onRow: (x) => eventDrawer(x.event_id), sort: sortOf(f, 'ts'), onSort: onSort(f) }),
      pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }), (n) => setF({ limit: String(n), offset: '' }))) : (d.total ? h('div', {}, empty('This page is past the end of the results.', h('button', { type: 'button', onclick: () => setF({ offset: '' }) }, 'Go to the first page'))) : null), 'No events match these filters. Widen the time range, or remove the search text or another filter. An empty result does not show that nothing happened: check that agents are sending data.', 'Searching events…');
  } else if (tab === 'investigations') {
    body.append(h('div', { class: 'notice', role: 'note' }, h('b', {}, 'Investigations are cases you create. '), 'Add alerts to one and keep notes while you look into them. ', h('a', { href: href('incidents') }, 'Incidents'), ' are different: the correlation engine groups related alerts automatically. Closing one does not change the other.'));
    const list = h('div', {}); body.append(panel('se.investigations', 'Investigations', list, can('investigate') ? h('button', { class: 'primary', onclick: () => newInvestigation() }, 'New') : null));
    section(list, () => api('/investigations'), (d) => d.rows.length ? table([{ label: 'ID', key: 'investigation_id' }, { label: 'Title', key: 'title' }, { label: 'Status', render: (x) => h('span', { class: 'badge b-muted' }, x.status) }, { label: 'Alerts', key: 'alerts' }, { label: 'Severity', render: (x) => levelBadge(x.severity) }, { label: 'Updated', render: (x) => ftime(x.updated_ts) }, { label: 'By', key: 'updated_by' }], d.rows, { onRow: (x) => investigationDrawer(x.investigation_id) }) : null, 'No investigations yet. Open an alert and choose "Add to investigation".');
  } else if (tab === 'trends') body.append(securityTrends(f));
  return out;
}

// ------------------------------------------------------------------ response actions (their own page: an approval workflow, not a search)
function responsePage(f) {
  const out = h('div', {});
  out.append(head('Response Actions', 'Requests to contain or investigate, with their approval and recorded outcome. KAVACH carries out nothing itself except read-only host triage, and only on a host whose responder you installed and enabled.'),
    purposeLinks([['Request from an alert', href('security-events', {})], ['Request from an incident', href('incidents')], ['Request from a recommendation', href('recommendations')]]), responsePanel(f), responseChannelPanel(RC_UI));
  return out;
}

async function newInvestigation(alertIds = []) {
  const title = prompt('Investigation title'); if (!title) return;
  const r = await api('/investigations', { method: 'POST', body: { title, alert_ids: alertIds } }); toast('Created ' + r.investigation_id); if (cur().page === 'security-events') render();
}
function investigationDrawer(id) {
  fullPageFor('#/open?panel=investigation&id=' + encodeURIComponent(id));
  drawer('Investigation ' + id, async (body) => {
    const d = await api('/investigations/' + id); const i = d.investigation;
    const note = h('textarea', { rows: 2, placeholder: 'Add a note…', 'aria-label': 'Note' });
    put(body, kv({ Title: i.title, Status: i.status, Created: `${ftime(i.created_ts)} by ${i.created_by}`, Updated: `${ftime(i.updated_ts)} by ${i.updated_by}` }),
      h('h4', {}, 'Linked alerts'), table([{ label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Level', render: (x) => levelBadge(x.level) }, { label: 'Description', key: 'description' }, { label: 'Asset', key: 'hostname' }], d.alerts, { onRow: (x) => alertDrawer(x.alert_id) }),
      h('h4', {}, 'Notes'), i.notes.length ? h('div', {}, i.notes.map((n) => h('p', {}, h('b', {}, n.user), ` · ${ftime(n.ts)}`, h('br'), n.text))) : h('div', { class: 'muted' }, 'No notes.'),
      can('investigate') ? h('div', { class: 'row' }, note, h('button', { onclick: async () => { await api('/investigations/' + id, { method: 'POST', body: { note: note.value } }); investigationDrawer(id); } }, 'Add note'),
        h('select', { 'aria-label': 'Status', onchange: async (e) => { await api('/investigations/' + id, { method: 'POST', body: { status: e.target.value } }); toast('Status updated'); } }, ['open', 'in_progress', 'closed'].map((s) => h('option', { selected: s === i.status }, s)))) : null);
  });
}

// AI-generated alerts (source "ai-detector") are labelled everywhere; the drawer shows why, how sure it is, and links to the finding with its full evidence.
function aiAlertBanner(ctx) {
  const x = (ctx && ctx.ai) || {};
  return h('div', { class: 'callout warn', role: 'note' }, h('b', {}, 'AI-generated alert, unconfirmed. '), x.label || 'Raised by the AI detector, not by a rule.',
    h('div', { class: 'muted small' }, `Risk ${x.risk_score}/100 (a heuristic, not a probability) · model confidence ${x.confidence} · anomaly ${x.anomaly_score} · ${x.model || ''} · ${x.detector || ''}`),
    x.explanation ? h('div', {}, h('b', {}, 'Why: '), x.explanation) : null, x.uncertainty ? h('div', { class: 'muted small' }, h('b', {}, 'Not known: '), x.uncertainty) : null,
    x.finding_id ? h('div', { class: 'row' }, h('button', { onclick: () => { closeDrawer(); go('ai', { tab: 'detections', review: 'all' }); setTimeout(() => detectionDrawer(x.finding_id), 250); } }, 'Open the AI finding and its evidence')) : null);
}
// why a Wazuh or custom rule matched (recorded by the engine), with optional model help kept apart from it
function ruleMatchSection(a, d) {
  if (!/^(wazuh-\d+|sx-usr-[0-9a-f]{8})$/.test(a.rule_id || '')) return null;
  setRulesUi(rulesUi());
  const why = matchExplanation(d.context, (id) => h('button', { type: 'button', class: 'lnk mono', onclick: () => eventDrawer(id) }, id.slice(0, 18)));
  const ids = d.events.map((x) => x.event_id).slice(0, 4);
  return h('div', {}, h('h4', {}, 'Why this rule matched'), why || h('p', { class: 'small muted' }, 'This alert was raised before match detail was recorded.'),
    h('div', { class: 'row' }, h('button', { type: 'button', class: 'mini-btn', onclick: () => ruleDrawer(a.rule_id) }, 'Open the rule'),
      can('admin') && ids.length ? h('button', { type: 'button', class: 'mini-btn', onclick: () => { closeDrawer(); go('rules', { tab: 'editor', kind: 'custom', events: ids.join(',') }); } }, 'Write a rule from these events') : null),
    why ? aiHelp([['Explain this match with AI', () => ({ task: 'why', alert_id: a.alert_id })]]) : null);
}
/** the OWASP Top 10:2025 part of an alert: the mapping (from the alert itself) and, below it, everything stored about the finding the alert belongs to */
function owaspAlertSection(a, o) {
  if (!o) return null;
  if (!o.categories.length) return h('div', {}, h('h4', {}, 'OWASP Top 10:2025'), h('div', { class: 'muted small' }, 'Not mapped to a category. ' + o.unmapped_reason));
  const age = Date.now() - Date.parse(String(a.ts).replace(' ', 'T') + (/Z$/.test(a.ts) ? '' : 'Z'));
  const range = age < 29 * 86400000 ? '30d' : '';
  return h('div', {}, h('h4', {}, 'OWASP Top 10:2025'), o.categories.map((c) => {
    const box = h('div', {});
    if (range) section(box, () => api(`/owasp/finding?range=${range}&id=${c.finding_id}`), (d) => findingView(d.finding), 'No detail.', 'Reading the evidence, related records and blast radius…');
    else box.append(h('div', { class: 'notice' }, 'This alert is older than the 30-day window, so the combined OWASP detail is not available. The record below is complete.'));
    return h('div', {}, h('p', {}, h('b', {}, `${c.code} ${c.name}`), ` · ${c.relation}, confidence ${c.confidence}. ${c.rationale} `,
      h('a', { href: c.url, target: '_blank', rel: 'noopener noreferrer' }, 'OWASP description'), range ? [' · ', h('a', { href: `#/owasp?range=${range}&finding=${c.finding_id}`, onclick: () => closeDrawer() }, 'Open as a page')] : null),
      range ? h('details', { open: o.categories.length === 1 }, h('summary', {}, 'Full OWASP alert details (this rule on this host, last 30 days)'), box) : box);
  }));
}
function alertDrawer(id) {
  fullPageFor('#/open?panel=alert&id=' + encodeURIComponent(id));
  drawer('Alert', async (body) => {
    const d = await api('/alerts/' + encodeURIComponent(id)); const a = d.alert;
    const st = h('select', { 'aria-label': 'Status' }, ['new', 'investigating', 'escalated', 'false_positive', 'resolved'].map((s) => h('option', { selected: s === a.status }, s)));
    const note = h('input', { placeholder: 'Note (optional)', 'aria-label': 'Note' });
    const asg = h('select', { 'aria-label': 'Assignee' }, h('option', { value: '' }, 'keep owner (' + (a.assignee || 'unassigned') + ')'), h('option', { value: ME.user }, 'assign to me'), h('option', { value: '-' }, 'unassign'));
    const aiBox = h('div', {}), respBox = h('div', {});
    put(body, 
      h('div', { class: 'row' }, levelBadge(a.level), h('b', {}, a.description), demoTag(a)),
      a.source === 'ai-detector' ? aiAlertBanner(d.context) : null,
      a.source === 'ueba' ? uebaAlertBanner(d.context) : null,
      kv({ 'Alert ID': h('span', { class: 'mono' }, a.alert_id), Rule: `${a.rule_id} (${a.source})`, Time: ftimeFull(a.ts), Asset: ent('host', a.asset_id, a.hostname || a.asset_id), User: a.user ? ent('user', a.user) : '', 'Source IP': a.src_ip ? ent('ip', a.src_ip) : '', Process: a.process ? ent('process', a.process) : '', Location: a.location, Groups: tags(a.groups), 'MITRE ATT&CK': h('span', {}, a.mitre_ids.map((t) => h('a', { class: 'tag tech', href: 'https://attack.mitre.org/techniques/' + t.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer' }, t)), tags(a.mitre_tactics)), Detection: a.source === 'wazuh-ruleset' ? 'Wazuh ruleset' : a.source === 'ioc' ? 'Threat-intel match' : a.source === 'native' ? 'Native detection' : a.source, Assignee: a.assignee || 'unassigned', Compliance: tags(a.compliance) }),
      can('triage') ? h('div', { class: 'row' }, h('span', { class: 'muted' }, 'Triage:'), st, asg, note, h('button', { class: 'primary', onclick: async () => { await api(`/alerts/${encodeURIComponent(id)}/status`, { method: 'POST', body: Object.assign({ status: st.value, note: note.value }, asg.value ? { assignee: asg.value === '-' ? '' : asg.value } : {}) }); toast('Triage saved'); alertDrawer(id); } }, 'Save'),
        can('investigate') ? h('button', { onclick: () => newInvestigation([id]) }, 'New investigation') : null) : null,
      d.investigations.length ? h('div', {}, 'In investigations: ', d.investigations.map((x) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); investigationDrawer(x.investigation_id); } }, x.title + ' '))) : null,
      ruleMatchSection(a, d),
      owaspAlertSection(a, d.owasp),
      h('h4', {}, 'Response'), respBox,
      h('h4', {}, 'Raw log (secrets redacted at ingest)'), pre(d.full_log || '—'),
      h('h4', {}, 'Normalized / decoder context'), pre(d.context || {}),
      d.iocs.length ? h('div', {}, h('h4', {}, 'Threat-intel matches'), table([{ label: 'Type', key: 'ioc_type' }, { label: 'Value', key: 'ioc_value' }, { label: 'Feed', key: 'feed' }, { label: 'Confidence', key: 'confidence' }], d.iocs)) : null,
      h('h4', {}, `Source events (${d.events.length})`), d.events.length ? table([{ label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Type', key: 'family' }, { label: 'Log message', cls: 'wide', render: msgLink }], d.events, { onRow: (x) => eventDrawer(x.event_id) }) : h('div', { class: 'muted' }, 'Source events not found (aged out?).'),
      h('h4', {}, 'Related alerts on this asset (±1h)'), d.related.length ? table([{ label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Level', render: (x) => levelBadge(x.level) }, { label: 'Description', key: 'description' }], d.related, { onRow: (x) => alertDrawer(x.alert_id) }) : h('div', { class: 'muted' }, 'None'),
      d.sameSrc.length ? h('div', {}, h('h4', {}, `Same source IP on other assets (${a.src_ip})`), table([{ label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Asset', key: 'hostname' }, { label: 'Description', key: 'description' }], d.sameSrc, { onRow: (x) => alertDrawer(x.alert_id) })) : null,
      d.history.length ? h('div', {}, h('h4', {}, 'Triage history'), table([{ label: 'When', render: (x) => ftime(x.updated_ts) }, { label: 'Status', key: 'status' }, { label: 'By', key: 'updated_by' }, { label: 'Note', key: 'note' }], d.history)) : null,
      h('h4', {}, 'AI assessment (advisory, not a detection)'), aiBox);
    aiBox.replaceChildren(aiPanel(id)); renderResponse(respBox, a);
  });
}

// ------------------------------------------------------------------ AI assessment (port of the NDR AI panel): structured, advisory, checked against the detection
const AI_STATUS = { completed: ['b-ok', 'Completed'], pending: ['b-medium', 'Pending'], running: ['b-medium', 'Running'], failed: ['b-critical', 'Failed'], unavailable: ['b-muted', 'Unavailable'], not_configured: ['b-muted', 'Not configured'], none: ['b-muted', 'Not analysed yet'] };
const AI_ASSESS = { benign_likely: 'Likely benign', suspicious_activity: 'Suspicious activity', attempted_attack: 'Attempted attack', needs_investigation: 'Needs investigation', insufficient_evidence: 'Insufficient evidence' };
const AI_OUTCOME = { attempt_observed: 'Attempt observed', possible_access: 'Possible access', activity_observed: 'Activity observed', inconclusive: 'Inconclusive' };
const AI_WHY = { pending: 'Waiting in the analysis queue. The detection and alert are already complete.', running: 'The local model is analysing the evidence now.', unavailable: 'The local model is not reachable (or the configured model is missing). The analysis waits and is retried automatically.',
  not_configured: 'AI explanations are turned off or not configured. Detection, correlation and alerting work without them.', failed: 'The model did not produce a valid answer. The reason is below; the detection is unaffected.', none: 'No analysis has been requested or scheduled for this alert group yet.' };
const AI_WARN = { unsupported_claim: 'States an attack failed or succeeded without evidence', intel_claim: 'Calls an address "known malicious" from a feed match', duration_mismatch: 'States a duration that does not match the evidence', outcome_differs: 'Its outcome differs from the deterministic outcome (the deterministic outcome stands)',
  remediation_text: 'Contains a command or an automatic-action instruction (never executed)', ungrounded_numbers: 'Cites numbers that are not in the evidence', ungrounded_address: 'Names addresses that are not in the evidence', ungrounded_host_name: 'Names hosts that are not in the evidence', inconsistent: 'Internally inconsistent' };
function aiList(title, items, hyp, refs) {
  if (!items || !items.length) return null;
  return h('div', {}, h('div', { class: 'sec-label' }, title), h('ul', { class: hyp ? 'ai-hyp' : '' }, items.map((x) => h('li', {}, aiText(x, refs)))));
}
// model text with A1/E2 references turned into links to the sampled alert or event. Only a reference present in THIS report's refs becomes a link; anything else stays plain text.
function aiText(text, refs) {
  return AI.splitRefs(text, refs).map((p) => (p.ref ? h('button', { class: 'lnk mono', title: `${p.type === 'alert' ? 'Open alert' : 'Open event'} ${p.ref}`, onclick: () => (p.type === 'alert' ? alertDrawer(p.id) : eventDrawer(p.id)) }, p.ref) : p.text));
}
const aiErrLine = (e, admin) => (e ? `${e.text || 'The analysis did not complete.'}${e.detail ? ' Detail (administrators only): ' + e.detail : ''}` : '');
// The data behind an analysis: what the evidence package holds, with every sampled alert and event opening the real record. Facts here are read from stored telemetry; nothing in this block is model output.
function aiEvidenceDom(rep) {
  const m = AI.evidenceModel(rep.evidence, rep.refs); const s = m.scope;
  if (!m.present) return h('div', { class: 'notice' }, 'The stored evidence for this analysis could not be read, so the data behind it cannot be shown. The exact package is in "Show the exact package".');
  const det = m.deterministic; let raw = false; const rawBox = h('div', {});
  const rows = (label, a, key, type) => (a.length ? h('div', {}, h('div', { class: 'sec-label' }, label), h('div', { class: 'row' }, a.map((x) => h('span', { class: 'chip' }, type ? ent(type, x[key], x[key]) : x[key], h('b', {}, ' ×' + num(x.count)))))) : null);
  return h('div', { class: 'ai-evidence' },
    h('div', { class: 'notice' }, h('b', {}, 'Observed in your data, not AI. '), 'Everything below was read from stored alerts, events and inventory and is the exact material the model was given.'),
    kv({ Host: s.asset_id ? ent('host', s.asset_id, s.hostname || s.asset_id) : '', OS: s.os, Rule: s.rule_id ? ent('rule', s.rule_id) : '', 'Rule description': s.rule_description, 'Detection source': s.detection_source, Severity: s.severity ? `${s.severity} (level ${s.max_level})` : '',
      Alerts: s.alert_count !== null ? num(s.alert_count) : '', 'First / last alert': s.first_seen ? `${ftime(s.first_seen)} to ${ftime(s.last_seen)}` : '', Duration: s.duration_human, 'Window analysed': s.window_hours ? `${s.window_hours} h before the newest alert` : '',
      'MITRE ATT&CK': s.mitre.map((t) => h('a', { href: `https://attack.mitre.org/techniques/${String(t).replace('.', '/')}/`, target: '_blank', rel: 'noopener noreferrer' }, t + ' ')) }),
    det ? h('div', { class: 'callout' }, h('b', {}, 'Deterministic assessment (computed from stored data): '), `${AI.OUTCOME[det.outcome_state] || det.outcome_state}, severity ${det.severity}. `, (det.basis || []).join(' '), ' ', h('span', { class: 'muted' }, 'This is a rule of this application, not the model.')) : null,
    m.followed_by_success && m.followed_by_success.observed ? h('div', { class: 'notice' }, `An authentication success from ${num(m.followed_by_success.matching_sources)} of the same source address(es) followed on this host (${num(m.followed_by_success.success_alerts)} success alert(s), first ${ftime(m.followed_by_success.first_success_at)}). It shows a login succeeded after the activity, not that the two are connected.`) : null,
    m.same_source_elsewhere ? h('div', { class: 'muted small' }, `The most frequent source ${m.same_source_elsewhere.source} also triggered ${num(m.same_source_elsewhere.alerts_24h)} alert(s) on ${num(m.same_source_elsewhere.hosts)} host(s) in the last 24 h.`) : null,
    rows('Top sources', m.sources, 'src_ip', 'ip'), rows('Users', m.users, 'user', 'user'), rows('Processes', m.processes, 'process'), rows('Locations', m.locations, 'location'),
    h('h4', {}, `Sampled alerts (${m.alerts.length}${s.alert_count !== null ? ' of ' + num(s.alert_count) : ''})`), m.alerts.length ? table([{ label: 'Ref', render: (x) => h('span', { class: 'mono' }, x.ref) }, { label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Level', render: (x) => levelBadge(Number(x.level)) }, { label: 'Description', key: 'description' },
      { label: 'User', render: (x) => x.user || h('span', { class: 'dim' }, '—') }, { label: 'Source', render: (x) => (x.src_ip ? ent('ip', x.src_ip) : h('span', { class: 'dim' }, '—')) }], m.alerts, { onRow: (x) => x.id && alertDrawer(x.id) }) : h('div', { class: 'muted' }, 'No alerts were sampled.'),
    h('h4', {}, `Sampled events (${m.events.length})`), m.events.length ? table([{ label: 'Ref', render: (x) => h('span', { class: 'mono' }, x.ref) }, { label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Family', key: 'family' }, { label: 'Message', render: (x) => h('span', { title: x.message }, short(x.message || '', 120)) },
      { label: 'User', render: (x) => x.user || h('span', { class: 'dim' }, '—') }, { label: 'Source', render: (x) => (x.src_ip ? ent('ip', x.src_ip) : h('span', { class: 'dim' }, '—')) }], m.events, { onRow: (x) => x.id && eventDrawer(x.id) }) : h('div', { class: 'muted' }, 'No events were attached to the sampled alerts.'),
    m.intel.length ? h('div', {}, h('h4', {}, 'Threat-intelligence matches'), h('ul', { class: 'plain' }, m.intel.map((i) => h('li', {}, `${i.type} ${i.value} from ${i.feed}, confidence ${i.confidence}`)), h('li', { class: 'muted small' }, 'A feed match is context, not proof about this activity.'))) : null,
    (m.host.listeners.length || m.host.file_changes.length || m.host.vulnerabilities.length || m.host.config_risks.length) ? h('div', {}, h('h4', {}, 'Host background'), h('div', { class: 'muted small' }, m.host.note),
      h('ul', { class: 'plain small' }, m.host.listeners.length ? h('li', {}, 'Listening: ' + m.host.listeners.map((l) => `${l.port} (${l.process || '?'})`).join(', ')) : null, m.host.file_changes.length ? h('li', {}, 'Recent file changes: ' + m.host.file_changes.map((c) => `${c.path} ×${c.count}`).join(', ')) : null,
        m.host.vulnerabilities.length ? h('li', {}, 'Vulnerabilities: ' + m.host.vulnerabilities.map((v) => `${v.findings} ${v.severity}${v.known_exploited ? ` (${v.known_exploited} known exploited)` : ''}`).join(', ')) : null, m.host.config_risks.length ? h('li', {}, 'Configuration risks: ' + m.host.config_risks.map((c) => `${c.count} ${c.severity}`).join(', ')) : null)) : null,
    h('h4', {}, 'Limits of this evidence'), h('ul', { class: 'plain small' }, AI.limitsText(m, rep.sanitization).map((t) => h('li', {}, t))),
    h('div', { class: 'row' }, h('button', { onclick: (e) => { raw = !raw; e.target.textContent = raw ? 'Hide the exact package' : 'Show the exact package sent to the model'; rawBox.replaceChildren(raw ? pre(rep.evidence) : ''); } }, 'Show the exact package sent to the model'), h('span', { class: 'muted small mono' }, `sha256 ${String(rep.evidence_hash).slice(0, 16)}`)), rawBox);
}
// the AI-generated part of a report. Shared by the alert drawer and the analysis drawer; `run` re-reads the report.
function aiReportDom(d, alertId, run, opts = {}) {
  const [cls, label] = AI.stateInfo(d.status); const rep = d.report, r = rep && rep.result; const warns = (rep && rep.validation && rep.validation.warnings) || []; const refs = (rep && rep.refs) || {};
  const stale = AI.staleness(d.stale); const cmp = r && AI.outcomeCompare(r.outcome_view, rep.evidence && rep.evidence.deterministic_assessment);
  const fb = (rating) => h('button', { onclick: async () => { const c = rating < 0 ? prompt('What was wrong? (optional)') || '' : ''; await api(`/ai/analyses/${rep.id}/feedback`, { method: 'POST', body: { rating, comment: c } }); toast('Thanks, feedback recorded'); } }, rating > 0 ? 'Helpful' : 'Not helpful');
  let showEv = false; const evBox = h('div', {});
  return h('div', { class: 'ai-stack' },
    h('div', { class: 'row' }, h('span', { class: 'badge ' + cls }, label), d.status !== 'completed' ? h('span', { class: 'muted small' }, AI.stateInfo(d.status)[2]) : null),
    d.last_failure && d.status === 'failed' ? h('div', { class: 'notice', role: 'alert' }, aiErrLine(d.last_failure)) : null,
    d.in_progress && d.in_progress.last_error && d.status !== 'completed' ? h('div', { class: 'muted small' }, `Last attempt: ${aiErrLine(d.in_progress.last_error)} (attempt ${d.in_progress.attempts}). ${d.in_progress.last_error.waits ? 'The analysis waits and is retried automatically; this does not use up attempts.' : 'It is retried a limited number of times.'}`) : null,
    stale ? h('div', { class: 'notice' + (stale.tone === 'warn' ? ' state err' : ''), role: 'status' }, stale.text) : null,
    rep ? h('section', { class: 'ai-frame', 'aria-label': 'AI-generated assessment' },
      h('div', { class: 'ai-banner' }, h('span', { class: 'evclass intel' }, 'AI-generated interpretation'), h('span', {}, d.label)),
      h('div', { class: 'ai-body' },
        rep.disagreement ? h('div', { class: 'callout warn', role: 'alert' }, h('b', {}, 'The model disagrees with the detection. '), rep.disagreement.note) : null,
        warns.length ? h('div', { class: 'callout warn', role: 'alert' }, h('b', {}, 'Check this analysis. '), warns.map((w) => { const k = w.split(':')[0]; return h('div', {}, h('b', {}, (AI_WARN[k] || k.replace(/_/g, ' ')) + '. '), h('span', { class: 'muted small' }, w.slice(k.length + 1).trim())); })) : null,
        h('div', {}, h('div', { class: 'sec-label' }, 'Executive summary (model-written)'), h('p', { class: 'ai-sum' }, aiText(r.incident_summary, refs))),
        h('div', { class: 'row' }, h('span', { class: 'pill', title: "The model's reading of the activity; it does not change the detection" }, 'model view: ' + (AI_ASSESS[r.assessment] || r.assessment)),
          h('span', { class: 'pill' + (cmp && cmp.same === false ? ' warn' : ''), title: cmp && cmp.text ? cmp.text : 'What the telemetry suggests happened; there is no "confirmed compromise" value' }, 'outcome (model): ' + (AI.OUTCOME[r.outcome_view] || r.outcome_view)),
          cmp && cmp.det ? h('span', { class: 'pill', title: 'Computed from stored data by a fixed rule of this application, not by the model' }, 'outcome (data): ' + cmp.det) : null,
          h('span', { class: 'pill', title: 'Not a probability' }, 'confidence: ' + r.analysis_confidence), h('span', { class: 'pill', title: 'Advice only' }, 'suggested priority: ' + r.suggested_priority), (r.possible_attack_categories || []).map((c) => h('span', { class: 'tag' }, c.replace(/_/g, ' ')))),
        cmp && cmp.same === false ? h('div', { class: 'muted small' }, cmp.text) : null,
        r.confidence_reason ? h('div', { class: 'muted' }, h('b', {}, 'Why this confidence: '), aiText(r.confidence_reason, refs)) : null,
        (r.conclusions || []).length ? h('div', {}, h('div', { class: 'sec-label' }, 'Conclusions and the observations behind each'), (r.conclusions || []).map((c, k) => h('div', { class: 'ai-conc' }, h('div', {}, h('b', {}, `${k + 1}. `), aiText(c.claim, refs)), h('div', { class: 'muted small' }, 'Based on: ', c.basis.flatMap((b, i) => [i ? ' · ' : '', aiText(b, refs)]))))) : null,
        aiList('Facts the model cites (verify them in the observed data)', r.observed_facts, false, refs), aiList('Supporting evidence', r.supporting_evidence, false, refs), aiList('Contradicting evidence', r.contradictory_evidence, false, refs), aiList('Benign explanations to consider', r.benign_explanations, false, refs),
        aiList('Hypotheses (possibilities, not established)', r.hypotheses, true, refs), aiList('Suspicious indicators', r.suspicious_indicators, false, refs), aiList('Telemetry the model says is missing', r.missing_telemetry, false, refs), aiList('Suggested investigation steps (advisory, nothing is executed)', r.recommended_actions, false, refs),
        h('div', { class: 'muted small' }, 'Uncertainty: the model’s confidence is a label, not a probability, and the claim checks only catch some kinds of error. A report that passes them can still be wrong.'),
        h('div', { class: 'muted small mono' }, `model ${rep.model}${rep.model_digest ? ' (' + String(rep.model_digest).slice(0, 14) + ')' : ''} · prompt ${rep.prompt_version} · schema ${rep.schema_version} · ${num(rep.duration_ms)} ms · ${rep.alert_count} alerts in the group · ${rep.trigger} · written ${ftime(rep.ts)}`),
        (rep.sanitization && (rep.sanitization.injection_flagged || rep.sanitization.redactions)) ? h('div', { class: 'muted small' }, `Before analysis: ${rep.sanitization.redactions || 0} secret(s) redacted, ${rep.sanitization.injection_flagged || 0} string(s) that looked like instructions removed.`) : null,
        h('div', { class: 'row' }, opts.noEvidence ? null : h('button', { onclick: (e) => { showEv = !showEv; e.target.textContent = (showEv ? 'Hide' : 'Show') + ' the data behind this analysis'; evBox.replaceChildren(showEv ? aiEvidenceDom(rep) : ''); } }, 'Show the data behind this analysis'), can('feedback') ? [fb(1), fb(-1)] : null), evBox)) : null,
    d.history && d.history.length > 1 ? h('div', { class: 'muted small' }, 'History: ' + d.history.map((x) => `${x.status}${x.error_kind ? ' (' + x.error_kind + ')' : ''} ${ftime(x.created_ts)}`).join(' · ')) : null);
}
function aiPanel(alertId, opts = {}) {
  const body = h('div', {}); let run = null;
  const analyse = h('button', { onclick: async (e) => { e.target.disabled = true; try { const r = await api('/ai/reanalyze', { method: 'POST', body: { alert_id: alertId } }); toast(r.queued ? 'Queued for analysis' : (r.note || 'Not queued')); run(); } catch (x) { toast(x.message); } e.target.disabled = false; } }, 'Analyse');
  const p = panel('ai.report', 'AI assessment', body, can('ai') ? analyse : null);
  run = section(body, () => api('/ai/report' + qs({ alert_id: alertId })), (d) => {
    if (['pending', 'running'].includes(d.status)) setTimeout(() => { if (body.isConnected) run(); }, 8000);
    analyse.textContent = d.report ? 'Re-analyse' : 'Analyse'; analyse.disabled = !d.enabled || ['pending', 'running'].includes(d.status);
    return aiReportDom(d, alertId, run, opts);
  }, 'Nothing to show.');
  return p;
}
// one alert group's analysis, opened from the AI Analysis page: the group, the data behind it (observed), the model's interpretation, and where to look next.
function aiAnalysisDrawer(x) {
  fullPageFor('#/open?panel=ai-group&id=' + encodeURIComponent(x.anchor_alert_id));
  drawer('AI analysis of an alert group', async (b) => {
    const alertId = x.anchor_alert_id; let d = await api('/ai/report' + qs({ alert_id: alertId })); const rep = d.report;
    const m = rep ? AI.evidenceModel(rep.evidence, rep.refs) : null; const steps = m && m.present ? AI.nextSteps(m, alertId) : [];
    const refresh = async () => { closeDrawer(); aiAnalysisDrawer(x); };
    const analyse = can('ai') ? h('button', { disabled: !d.enabled || ['pending', 'running'].includes(d.status), onclick: async (e) => { e.target.disabled = true; try { const r = await api('/ai/reanalyze', { method: 'POST', body: { alert_id: alertId } }); toast(r.queued ? 'Queued for analysis' : (r.note || 'Not queued')); refresh(); } catch (er) { toast(er.message); e.target.disabled = false; } } }, rep ? 'Re-analyse' : 'Analyse') : null;
    put(b, h('div', { class: 'notice' }, d.label),
      h('div', { class: 'row' }, h('button', { onclick: () => { closeDrawer(); alertDrawer(alertId); } }, 'Open the alert'), analyse, h('a', { class: 'btn', href: href('ai', { alert: alertId }), onclick: () => closeDrawer(), title: 'A link that opens this analysis' }, 'Link to this analysis')),
      h('h3', {}, 'What the data shows'), rep ? aiEvidenceDom(rep) : h('div', { class: 'notice' }, 'No analysis has been written for this alert group, so no evidence package exists. Nothing was sent to the model. The group’s alerts are still available from the alert.'),
      h('h3', {}, 'What the model made of it'), aiReportDom(d, alertId, null, { noEvidence: true }),
      steps.length ? h('div', {}, h('h3', {}, 'Where to look next'), h('div', { class: 'small muted' }, 'Links to pages that already exist, built from values in the evidence. They are not AI output and nothing happens until you open them.'),
        h('ul', { class: 'plain' }, steps.map((s) => h('li', {}, h('a', { href: href(s.page, s.params), onclick: () => closeDrawer() }, s.label), ' ', h('span', { class: 'muted small' }, s.why))))) : null,
      h('div', { class: 'muted small' }, 'To act on anything here, an analyst requests a response action under Security Events, which needs a second person’s approval. The AI cannot request or take one.'));
  });
}

// ------------------------------------------------------------------ events: one readable message, one full page per event
// The message shown in lists is the readable text the API built (eventfmt.js); a small tag says when it is not simply the stored message.
function messageDom(x, content, textClass) {
  const r = x.readable; const src = r && EV.READABLE_SOURCE[r.source];
  return h('span', {}, h('span', { class: textClass || '' }, content || EV.messageText(x) || h('span', { class: 'dim' }, 'Not recorded')), src ? h('span', { class: 'tag src-tag', title: [r.note, ...(r.warnings || [])].join(' ') }, src) : null);
}
const rememberRow = (id) => { const sa = document.querySelector('.scrollarea'); EV.rememberPosition(sessionStorage, location.hash, sa ? sa.scrollTop : 0, id); };
// the window a list showed (reported by the server with its results), so that "the last 24 hours" can be kept when a result is opened
let LIST_WINDOW = { hash: '', asof: '' }; let DISC_DRAFT = null;
const noteWindow = (serverTo) => { LIST_WINDOW = { hash: location.hash, asof: EV.isoOf(serverTo) }; };
const originNow = () => { const o = EV.originFor(location.hash); return LIST_WINDOW.hash === location.hash ? EV.pinHash(o, LIST_WINDOW.asof) : o; };
function openEvent(index, id) {
  const onList = !location.hash.startsWith('#/event?'); const origin = originNow();
  if (onList) {
    // both ways back (the link on the page and the browser's Back button) must find the same window, so the list's own history entry is updated too
    if (origin && origin !== location.hash) history.replaceState(null, '', origin);
    if (DISC_DRAFT && location.hash.startsWith('#/discover')) EV.saveDraft(sessionStorage, DISC_DRAFT());
    rememberRow(id);
  }
  closeDrawer(); document.querySelectorAll('.modal-back').forEach((x) => x.remove());
  location.hash = EV.eventHref(index, id, origin);
}
// a real link, so an event can be opened in a new tab; a plain click remembers where the analyst was in the list
function eventLink(index, id, content, attrs = {}) {
  return h('a', { href: EV.eventHref(index, id, originNow()), 'data-ev': id, ...attrs, onclick: (e) => { e.stopPropagation(); if (e.metaKey || e.ctrlKey || e.shiftKey || e.button) return; e.preventDefault(); openEvent(index, id); } }, content);
}
const msgLink = (x) => eventLink('events', x.event_id, messageDom(x), { class: 'ev-msg-link' });
// A table that fits its space instead of scrolling sideways: columns that do not fit move into the widest cell as "name: value" lines, and on a narrow
// screen each row becomes a card. Nothing is dropped. specs: the table() columns plus { key, w, keep, flex, prio } (EV.fitColumns).
function fitTable(specs, rows, opts = {}) {
  return fluid((width) => {
    if (width < 600) return table(specs, rows, { ...opts, cls: `${opts.cls || ''} cards`.trim() });
    const { shown, folded } = EV.fitColumns(width - 4, specs);
    const away = specs.filter((c) => folded.includes(c.key)); const val = (c, x) => (c.render ? c.render(x) : x[c.key]);
    const cols = specs.filter((c) => shown.includes(c.key)).map((c) => ({ ...c, cls: c.cls || 'fitcol', render: c.flex && away.length ? (x) => h('div', {}, val(c, x), h('div', { class: 'folded' }, away.map((a) => { const v = val(a, x); const none = Object.prototype.hasOwnProperty.call(x, a.key) && (x[a.key] === '' || x[a.key] === null || (Array.isArray(x[a.key]) && !x[a.key].length));      // an empty value is not worth a line; the event page lists it as not recorded
      return none || v === '' || v === null || v === undefined ? null : h('span', { class: 'fold' }, h('b', {}, `${a.label}: `), v); }))) : c.render }));
    const t = table(cols, rows, { ...opts, cls: `${opts.cls || ''} fit`.trim() });
    t.querySelectorAll('th').forEach((th, i) => { if (!cols[i].flex) th.style.width = cols[i].w + 'px'; });
    const sorts = away.filter((c) => c.sort && opts.onSort);
    return h('div', {}, sorts.length ? h('div', { class: 'row small fold-sort' }, h('span', { class: 'muted' }, 'Also sort by:'), sorts.map((c) => h('button', { type: 'button', class: 'lnk', onclick: () => opts.onSort(c.sort) }, c.label + (opts.sort && opts.sort.col === c.sort ? (opts.sort.dir === 'asc' ? ' ▲' : ' ▼') : '')))) : null, t);
  });
}
const fit = (key, extra) => ({ key, w: EV.COLUMN_WIDTH[key] || 140, ...extra });
// after coming back from an event: the same place in the list, with the opened row marked
function restorePosition() {
  const p = EV.takePosition(sessionStorage, location.hash); if (!p) return;
  const go1 = (final) => { const sa = document.querySelector('.scrollarea'); if (!sa) return; sa.scrollTop = p.top; const a = [...document.querySelectorAll('main [data-ev]')].find((x) => x.getAttribute('data-ev') === p.id); const tr = a && a.closest('tr');
    if (tr) { tr.classList.add('sel'); if (final) { const r = tr.getBoundingClientRect(), v = sa.getBoundingClientRect(); if (r.bottom > v.bottom || r.top < v.top) tr.scrollIntoView({ block: 'center' }); } } };
  setTimeout(() => go1(false), 60); setTimeout(() => go1(true), 600);          // again once the chart and the search builder above have taken their height
}
function eventDrawer(id) { openEvent('events', id); }          // every older "open this event" action goes to the full page

const missing = () => h('span', { class: 'dim' }, 'Not recorded');
function fieldValue(r, doc) {
  if (r.value === null) return missing();
  if (r.kind === 'time') return ftimeFull(r.value);
  if (r.kind === 'host') return ent('host', doc.asset_id || r.value, r.value);
  if (['ip', 'user', 'rule'].includes(r.kind)) return ent(r.kind, r.value);
  if (r.kind === 'severity') return Number(r.value) ? levelBadge(Number(r.value)) : '0';
  if (r.kind === 'mitre') return h('span', {}, (doc.mitre_ids || []).map((t) => h('a', { class: 'tag tech', href: 'https://attack.mitre.org/techniques/' + encodeURIComponent(String(t).split('.')[0]) + (String(t).includes('.') ? '/' + encodeURIComponent(String(t).split('.')[1]) : '') + '/', target: '_blank', rel: 'noopener noreferrer', title: 'Open ATT&CK technique (opens attack.mitre.org)' }, t)));
  return r.value;
}
const copyText = (text, done) => { if (!navigator.clipboard) { toast('Copying needs a secure (https) connection'); return; } navigator.clipboard.writeText(text).then(() => toast(done), () => toast('Could not copy')); };
const downloadRecord = (path, params) => async (e) => { const b = e.currentTarget; b.disabled = true; try { const r = await downloadFile(path, params); toast(`Downloaded ${r.name} (recorded in the audit log)`); } catch (x) { toast('Download failed: ' + x.message); } finally { b.disabled = false; } };
function matchNotice(terms) {
  const pos = terms.filter((t) => !t.negated); const neg = terms.filter((t) => t.negated);
  return h('div', { class: 'notice' }, h('b', {}, 'Search you came from: '), pos.map((t) => (t.kind === 'text' ? `the text “${t.value}”` : `${t.field} ${t.op === 'exists' ? 'has a value' : t.op === 'wild' ? 'looks like' : t.op === 'eq' ? 'is' : t.op} ${t.op === 'exists' ? '' : String(t.value)}`)).join('; ') || 'only exclusions were used', neg.length ? h('div', { class: 'small muted' }, 'Left out: ' + neg.map((t) => `${t.field || 'text'} ${t.value || ''}`).join(', ')) : null);
}
function eventPage(f) {
  if (EV.indexOf(f.index) === 'syslogs') return syslogEventPage(f);
  const index = EV.indexOf(f.index); const id = String(f.id || ''); const alerts = index === 'alerts'; const back = EV.backTarget(f); const noun = alerts ? 'Alert' : 'Event';
  const out = h('div', { class: 'ev-page' });
  const actions = h('div', { class: 'row ev-actions' });
  out.append(h('div', { class: 'ev-nav' }, h('a', { class: 'ev-back', href: back.href }, '‹ ' + back.label), back.restored ? h('span', { class: 'muted small' }, 'Your search, sort order and page are kept.') : null),
    head(`${noun} details`, alerts ? 'The stored detection record. Triage and response actions are in the alert view.' : 'Everything stored for this one event. Nothing on this page changes it.', actions));
  const body = h('div', {}); out.append(body);
  if (!id) { body.append(empty(`No ${noun.toLowerCase()} was named in this link.`, h('a', { href: back.href }, back.label))); return out; }
  const load = async () => {
    const stored = await api('/discover/doc' + qs({ index, id }));
    // related records are a separate request: if it fails the event itself is still shown, and the page says what is missing
    let related = null, relatedError = '';
    if (!alerts) { try { related = await api('/events/' + encodeURIComponent(id)); } catch (e) { relatedError = e.message || 'request failed'; } }
    const s = EV.searchOf(f.back); let terms = null;
    if (s && s.index === index) { try { terms = (await api('/discover/validate' + qs({ index, q: s.q }))).terms; } catch { terms = null; } }
    let ecs = null, ecsError = '';          // a separate request: if it fails (for example migration 031 is not applied) the event itself is still shown complete
    try { ecs = await api('/ecs/event' + qs({ index, id })); } catch (e) { ecsError = e.message || 'request failed'; }
    return { ...stored, related, relatedError, terms, ecs, ecsError };
  };
  section(body, load, (d) => {
    const doc = d.doc; const r = d.readable || { text: '', note: '', warnings: [] };
    const json = JSON.stringify(doc, null, 2);
    put(actions, h('button', { type: 'button', onclick: () => copyText(location.origin + location.pathname + EV.permalink(index, id), 'Link to this event copied') }, 'Copy link'),
      h('button', { type: 'button', onclick: () => copyText(json, 'JSON copied') }, 'Copy JSON'), h('button', { type: 'button', onclick: downloadRecord('/discover/export', { index, id }) }, 'Download JSON'),
      alerts ? h('button', { type: 'button', class: 'primary', onclick: () => alertDrawer(id) }, 'Triage this alert') : null,
      // a process start (the handler words it 'process start ...') has a tree; an exit or any other record does not
      !alerts && doc.family === 'process' && doc.asset_id && /^process start /.test(doc.message || '') ? h('a', { class: 'mini-btn', href: PT.treeHref(doc.asset_id, id) }, 'Process tree') : null);
    const level = Number(alerts ? doc.level : doc.severity);
    const block = (title, ...kids) => h('section', { class: 'panel' }, h('h3', {}, h('span', {}, title)), h('div', {}, ...kids));
    const raw = alerts ? doc.full_log : doc.raw; const structured = EV.structuredData(alerts ? doc.context : doc.data);
    const storedMessage = alerts ? doc.full_log : doc.message;
    const secs = EV.sections(doc, index);
    return h('div', {},
      h('section', { class: 'panel ev-summary' }, h('div', {},
        h('div', { class: 'ev-title' }, short(r.text.split('\n')[0], 240) || 'No readable message'),
        h('div', { class: 'row' }, level ? levelBadge(level) : h('span', { class: 'badge b-muted' }, 'severity 0'), demoTag(doc), h('span', { class: 'nowrap' }, ftimeFull(doc.ts)), doc.hostname ? ent('host', doc.asset_id || doc.hostname, doc.hostname) : null,
          h('span', { class: 'tag' }, alerts ? doc.source : doc.family), doc.rule_id ? ent('rule', doc.rule_id) : null, doc.user ? ent('user', doc.user) : null, doc.src_ip ? ent('ip', doc.src_ip) : null, doc.dst_ip ? h('span', {}, '→ ', ent('ip', doc.dst_ip)) : null))),
      d.terms ? matchNotice(d.terms) : null,
      d.relatedError ? h('div', { class: 'notice state err', role: 'alert' }, h('b', {}, 'Part of this page is missing. '), `Related alerts and nearby events could not be loaded (${d.relatedError}). The event itself is complete. `, h('button', { type: 'button', class: 'lnk', onclick: () => render() }, 'Retry')) : null,
      block('Readable message', h('div', { class: 'ev-message' }, r.text), r.note ? h('div', { class: 'muted small' }, r.note) : null, (r.warnings || []).map((w) => h('div', { class: 'cond-warn' }, w)), r.truncated ? h('div', { class: 'cond-warn' }, 'Shortened here. The complete record is below.') : null),
      h('div', { class: 'ev-grid' }, secs.map((sec) => block(sec.title, h('dl', { class: 'kv' }, sec.rows.flatMap((row) => [h('dt', {}, row.label), h('dd', {}, fieldValue(row, doc))])), sec.note ? h('div', { class: 'muted small' }, sec.note) : null))),
      block(alerts ? 'Raw log (as stored with the alert)' : 'Raw log (as stored)', raw ? h('div', {}, h('div', { class: 'row' }, h('button', { type: 'button', onclick: () => copyText(String(raw), 'Raw log copied') }, 'Copy raw log'), h('span', { class: 'muted small' }, 'Credentials recognised during ingestion may already be masked.')), pre(String(raw))) : h('div', { class: 'muted' }, 'No raw record is stored for this event.'),
        storedMessage && storedMessage !== raw ? h('details', {}, h('summary', {}, 'Stored message field, exactly as saved'), pre(String(storedMessage))) : null),
      block(alerts ? 'Detection context (structured data)' : 'Normalized structured data', structured.kind === 'empty' ? h('div', { class: 'muted' }, 'No structured data is stored for this event.') : h('div', {}, structured.kind === 'text' ? h('div', { class: 'cond-warn' }, 'This is not valid JSON (it may have been cut off at its storage size limit). It is shown exactly as stored.') : null, pre(structured.text))),
      block('All stored fields (JSON)', h('details', {}, h('summary', {}, 'Show the complete stored record'), pre(json))),
      block('ECS view (Elastic Common Schema)', ecsEventBlock(d.ecs, d.ecsError, index, id)),
      d.related ? block('Alerts raised by this event', d.related.alerts.length ? table([{ label: 'Level', cls: 'nw', render: (x) => levelBadge(x.level) }, { label: 'Description', cls: 'wide', key: 'description' }, { label: 'Rule', cls: 'nw', key: 'rule_id' }], d.related.alerts, { onRow: (x) => alertDrawer(x.alert_id) }) : h('div', { class: 'muted' }, 'No alert refers to this event (searched one day either side).')) : null,
      d.related ? block('Nearby events on this asset (5 minutes either side, up to 25)', d.related.near.length ? table([{ label: 'Time', cls: 'nw', render: (x) => ftime(x.ts) }, { label: 'Log message', cls: 'wider', render: msgLink }], d.related.near, { onRow: (x) => eventDrawer(x.event_id), cls: 'cards' }) : h('div', { class: 'muted' }, 'No other events from this asset in that window.')) : null);
  }, undefined, `Loading the ${noun.toLowerCase()}…`);
  return out;
}

// ------------------------------------------------------------------ threat intel
function threatIntel(f) {
  const out = h('div', {}); const manage = TI.canManageFeeds(ME && ME.permissions);
  const c = TI.tiQuery(f, common(f));
  const sel = (label, key, opts) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => setF({ [key]: e.target.value }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[key] || '') === v }, l))));
  out.append(head('Threat Intelligence', 'Indicators from your feeds, checked against logs, connections, file hashes and process command lines', manage ? h('span', { class: 'row' }, h('button', { class: 'primary', onclick: () => tiSourceModal(null, render) }, 'Add automatic feed'), h('button', { onclick: () => tiImportModal('', render) }, 'Upload indicators')) : null),
    toolbar(f, { extra: [sel('IOC type', 'ioc_type', TI.TYPE_OPTIONS), sel('Allowlisted', 'allowlisted', TI.ALLOW_OPTIONS)], searchHint: 'indicator, evidence or host' }));
  const kp = h('div', {}), tr = h('div', {}), tb = h('div', {}), fd = h('div', {}), al = h('div', {}), ty = h('div', {});
  const addEntry = can('allowlist') ? h('button', { onclick: () => tiAllowModal({}, render) }, 'Add entry') : null;
  out.append(kp, h('div', { class: 'grid g21' }, panel('ti.trend', 'IOC matches over time', tr), panel('ti.types', 'Indicators by type', ty)),
    panel('ti.feeds', 'Feed freshness', fd), panel('ti.table', 'Matched indicators', tb), panel('ti.allowlist', 'Allowlist (suppressed indicators)', al, addEntry));
  const href = (patch) => '#/threat-intel' + qs({ ...f, ...patch, offset: '' });
  const notice = (d, x) => h('div', { class: 'notice' + (x.tone === 'info' ? '' : ' state err'), role: x.tone === 'info' ? 'status' : 'alert' }, h('b', {}, x.title + '. '), x.text, ' ',
    x.action === 'feeds' ? h('button', { onclick: () => tiSourceModal(null, render) }, 'Add a feed') : x.action === 'show_allowlisted' ? h('a', { href: href({ allowlisted: 'show' }) }, 'Show them') : null);
  const none = (d) => { const e = TI.emptyState(d, f); return empty(e.title, e.text); };
  section(kp, async () => {
    try { return await api('/dashboards/threat-intel' + qs(c)); }
    catch (e) { for (const el of [tr, ty, tb, fd]) el.replaceChildren(empty('Could not load', e.message)); throw e; }
  }, (d) => {
    tr.replaceChildren(lineChart(d.trend, { order: ['ip', 'domain', 'hash'], bucket: d.range.bucket, onSelect: timeSel(f) }) || none(d));
    ty.replaceChildren(donut(d.types, { colorFn: (i) => BAND_COLORS[i.k], onClick: (i) => setF({ ioc_type: i.k }) }) || none(d));
    if (d.types.length) ty.append(h('div', { class: 'small muted', style: { marginTop: '6px' } }, d.types.map((t) => `${TI.TYPE_LABEL[t.k] || t.k}: ${num(Number(t.n))} indicator${Number(t.n) === 1 ? '' : 's'}`).join(' · ')));
    fd.replaceChildren(tiFeedsPanel(d, f, manage));
    tb.replaceChildren(d.table.length ? h('div', {}, table([
      { label: 'Indicator', render: (x) => h('span', {}, h('span', { class: 'tag' }, TI.TYPE_LABEL[x.ioc_type] || x.ioc_type), ' ', x.ioc_type === 'ip' ? ent('ip', x.ioc_value) : h('span', { class: 'mono' }, x.ioc_value), ' ', demoTag(x),
        x.allowlisted ? h('span', { class: 'badge b-muted', title: 'Suppressed by the allowlist: no alert, hidden by default' }, 'allowlisted') : null, x.listing && x.listing !== 'active' ? h('span', { class: 'badge b-medium', title: 'The indicator is no longer matched against new data' }, TI.listingLabel(x.listing)) : null) },
      { label: 'Confidence', sort: 'confidence', render: (x) => h('span', { class: 'badge b-' + (x.confidence >= 80 ? 'critical' : x.confidence >= 50 ? 'medium' : 'low') }, x.confidence) },
      { label: 'Feed', tip: 'The feed or feeds that list this indicator. Click a feed in Feed freshness to filter.', render: (x) => (x.feeds || []).join(', ') + (x.feed_age_days != null ? ` · ${x.feed_age_days}d old` : '') },
      { label: 'Source', tip: 'What kind of data the indicator was found in', render: (x) => (x.sources || []).join(', ') },
      { label: 'First seen', sort: 'first_seen', render: (x) => ftime(x.first_seen) }, { label: 'Last seen', sort: 'last_seen', render: (x) => ftime(x.last_seen) },
      { label: 'Matches', sort: 'matches', key: 'matches' }, { label: 'Assets', sort: 'assets', render: (x) => (x.hosts || []).join(', ') + (Number(x.assets) > (x.hosts || []).length ? ` +${Number(x.assets) - x.hosts.length}` : '') },
      { label: 'Tags', render: (x) => tags(x.tags) }], d.table, { onRow: (x) => iocDrawer(x, f), sort: sortOf(f, 'last_seen'), onSort: onSort(f) }),
      pager(d.total, d.limit, d.offset, (o) => setF({ offset: String(o) }), (n) => setF({ limit: String(n) }))) : none(d));
    const k = d.kpis; const shown = d.mode === 'only' ? 'allowlisted' : '';
    return h('div', {}, d.mode !== 'hide' ? h('div', { class: 'small muted', role: 'status' }, d.mode === 'only' ? 'Showing only allowlisted (suppressed) indicators.' : 'Showing allowlisted indicators together with the rest.') : null,
      TI.notices(d, { canManage: manage }).map((x) => notice(d, x)),
      h('div', { class: 'kpis' }, kpi('IOC matches', Number(k.iocs), `${num(Number(k.matches))} match${Number(k.matches) === 1 ? '' : 'es'} in total`), kpi('Affected assets', Number(k.assets)),
        kpi('High-confidence (≥80)', Number(k.high_conf), null, null, Number(k.high_conf) ? 'b-critical' : ''), kpi('Suppressed (allowlisted)', Number(k.allowlisted), 'matches hidden or shown as allowlisted', Number(k.allowlisted) ? href({ allowlisted: 'only' }) : null)),
      h('p', { class: 'small muted', role: 'note' }, TI.COVERAGE_LIMIT), tiWatch(d));
  });
  section(al, () => api('/ti/allowlist'), (d) => (d.rows.length ? h('div', {}, h('p', { class: 'small muted' }, d.scope_note), table([{ label: 'Type', render: (x) => TI.TYPE_LABEL[x.ioc_type] || x.ioc_type }, { label: 'Value', render: (x) => h('span', { class: 'mono' }, x.value) },
    { label: 'Scope', render: () => 'all assets' }, { label: 'Reason', key: 'reason' }, { label: 'By', key: 'created_by' }, { label: 'When', render: (x) => ftime(x.created_ts) },
    { label: '', render: (x) => (can('allowlist') ? h('span', { class: 'row' }, h('button', { onclick: () => tiAllowModal({ ioc_type: x.ioc_type, value: x.value, reason: x.reason, edit: true }, render) }, 'Edit'), h('button', { onclick: () => tiAllowModal({ ioc_type: x.ioc_type, value: x.value, reason: x.reason, remove: true }, render) }, 'Remove')) : null) }], d.rows)) : null), 'Nothing is allowlisted. An allowlisted indicator is not alerted on and its matches are hidden by default.');
  return out;
}

// While a sync is running the page checks again every few seconds, so the result appears without a reload (and stops when the user leaves the page).
function tiWatch(d) {
  const s = d.state || {}; if (!(s.syncing || []).length) return null;
  const at = location.hash; setTimeout(() => { if (location.hash === at && document.querySelector('.drawer, .modal-back') === null) render(); }, 6000);
  return null;
}
// Feed freshness: one row per feed with its schedule, the outcome of the last sync and the controls. Click a feed to filter matches to it.
function tiFeedsPanel(d, f, manage) {
  const feeds = d.feeds || [];
  if (!feeds.length) return h('div', {}, empty(d.state.code === 'feeds_unavailable' ? 'Feed status unknown' : 'No feeds loaded', manage ? 'Use “Add automatic feed” to download a feed on a schedule, or “Upload indicators”.' : 'Ask an administrator to configure a feed.'), h('p', { class: 'small muted' }, TI.NO_FETCH_NOTE),
    h('details', {}, h('summary', {}, 'What is matched'), tiCoverage(d)));
  const when = (t) => (t ? h('span', { title: ftimeFull(t) }, ftime(t)) : h('span', { class: 'muted' }, 'never'));
  return h('div', {}, table([
    { label: 'Feed', render: (x) => h('span', {}, h('b', {}, x.feed), ' ', h('span', { class: 'badge ' + (x.mode === 'auto' ? 'b-ok' : 'b-muted'), title: x.mode === 'auto' ? 'Downloaded by the feeds-worker on a schedule' : 'Indicators are uploaded by an administrator' }, x.mode === 'auto' ? 'automatic' : 'manual'),
      f.feed === x.feed ? h('span', { class: 'badge b-muted' }, 'filtered') : null, x.auto ? h('div', { class: 'small muted', title: x.auto.url }, `${x.auto.host} · ${TI.intervalLabel(x.auto.interval_h, x.auto.interval_min)}${x.auto.replace_mode ? ' · replace' : ''}${x.auto.credential ? ' · credential ' + x.auto.credential.env : ''}`) : (x.source ? h('div', { class: 'small muted' }, x.source) : null)) },
    { label: 'Indicators', tip: 'Active indicators (expired ones are not matched). The version counts the syncs that changed the content.', render: (x) => h('span', {}, num(x.active), x.expired ? h('span', { class: 'muted small' }, ` · ${num(x.expired)} expired`) : null, x.version ? h('span', { class: 'muted small' }, ` · v${x.version}`) : null, h('div', { class: 'small muted' }, `${x.ips} IP · ${x.domains} domain · ${x.hashes} hash`)) },
    { label: 'Last attempt', tip: 'The most recent sync or upload, whether it worked or not', render: (x) => h('span', {}, x.status === 'pending' ? h('span', { class: 'muted' }, 'not yet') : when(x.last_attempt), x.imported_by ? h('div', { class: 'small muted' }, 'by ' + x.imported_by) : null) },
    { label: 'Last success', tip: 'The last time the feed was fetched and applied (or confirmed unchanged). Freshness counts from here.', render: (x) => when(x.last_success) },
    { label: 'Next run', render: (x) => h('span', { class: x.auto && !x.auto.enabled ? 'muted' : '' }, TI.nextRunLabel(x), x.next_run ? h('div', { class: 'small muted', title: ftimeFull(x.next_run) }, ftime(x.next_run)) : null) },
    { label: 'Status', render: (x) => { const b = TI.feedBadge(x); return h('span', {}, h('span', { class: 'badge b-' + b.tone }, b.label),
      x.accepted !== null && x.status !== 'pending' ? h('div', { class: 'small muted' }, `${num(x.accepted)} accepted${x.rejected ? `, ${x.rejected} rejected` : ''}${x.withdrawn ? `, ${x.withdrawn} withdrawn` : ''}`) : null,
      x.last_error ? h('div', { class: 'small', style: { color: 'var(--sev-high)' } }, x.last_error) : null); } },
    { label: '', render: (x) => (manage ? h('span', { class: 'row' }, x.auto ? [
      h('button', { disabled: !x.auto.enabled || x.running, title: x.auto.enabled ? 'Download and apply this feed now' : 'Enable the feed first', onclick: async (e) => { e.stopPropagation(); try { const r = await api('/ti/sources/sync', { method: 'POST', body: { feed: x.feed } }); toast(r.note); render(); } catch (er) { toast(er.message); } } }, 'Sync now'),
      h('button', { onclick: async (e) => { e.stopPropagation(); try { await api('/ti/sources/toggle', { method: 'POST', body: { feed: x.feed, enabled: !x.auto.enabled } }); toast(x.auto.enabled ? 'Feed disabled' : 'Feed enabled'); render(); } catch (er) { toast(er.message); } } }, x.auto.enabled ? 'Disable' : 'Enable'),
      h('button', { onclick: (e) => { e.stopPropagation(); tiSourceModal(x, render); } }, 'Edit'),
      h('button', { onclick: (e) => { e.stopPropagation(); tiStopModal(x, render); } }, 'Stop automatic sync'),
      h('button', { class: 'danger', onclick: (e) => { e.stopPropagation(); tiRemoveModal(x, render); } }, 'Remove indicators')]
      : [h('button', { onclick: (e) => { e.stopPropagation(); tiImportModal(x.feed, render); } }, 'Update'), h('button', { class: 'danger', onclick: (e) => { e.stopPropagation(); tiRemoveModal(x, render); } }, 'Remove')]) : null) }],
  feeds, { onRow: (x) => setF({ feed: f.feed === x.feed ? '' : x.feed }) }), h('details', {}, h('summary', {}, 'What is matched'), tiCoverage(d)));
}
function tiCoverage(d) {
  const rows = d.sources || [];
  return h('div', {}, table([{ label: 'Data', key: 'label' }, { label: 'Field', render: (x) => h('span', { class: 'mono' }, x.field) }, { label: 'Types', render: (x) => x.types.map((t) => TI.TYPE_LABEL[t]).join(', ') }, { label: 'In this range', render: (x) => (x.state === 'unavailable' ? h('span', { class: 'badge b-medium' }, 'unavailable') : x.state === 'no_data' ? h('span', { class: 'badge b-muted' }, 'no data') : num(x.rows_in_range)) }, { label: 'What', key: 'note' }], rows),
    h('p', { class: 'small muted' }, (d.coverage && d.coverage.not_matched) || ''));
}

// Evidence for one indicator, in the side drawer so the page and its filters stay as they are.
function iocDrawer(x, f) {
  drawer(`${TI.TYPE_LABEL[x.ioc_type] || x.ioc_type} ${x.ioc_value}`, async (body) => {
    const scope = { range: f.range, from: f.from, to: f.to, asset: f.asset }; const PAGE = 25; let all = false; let rows = []; let d;
    const load = async (offset) => api('/ti/evidence' + qs({ type: x.ioc_type, value: x.ioc_value, ...(all ? {} : scope), limit: PAGE, offset }));
    d = await load(0); rows = d.evidence;
    const box = h('div', {});
    const draw = () => put(box, h('div', { class: 'row' }, h('span', { class: 'small muted' }, d.scoped ? `Matches in the current time range${f.asset ? ' and asset' : ''}: ${num(d.total)} on ${num(d.assets)} asset${d.assets === 1 ? '' : 's'}.` : `All recorded matches: ${num(d.total)} on ${num(d.assets)} asset${d.assets === 1 ? '' : 's'}.`),
      d.scoped || all ? h('button', { onclick: async () => { all = !all; d = await load(0); rows = d.evidence; draw(); } }, all ? 'Back to current range' : 'Show all time') : null),
      rows.length ? table([{ label: 'Time', render: (e) => ftime(e.ts) }, { label: 'Asset', key: 'hostname' }, { label: 'Derived match (found in)', tip: TI.EVIDENCE_KINDS.match.note, render: (e) => e.match_type }, { label: 'Field', render: (e) => h('span', { class: 'mono' }, e.field) }, { label: 'Feed', key: 'feed' }, { label: 'Confidence', key: 'confidence' },
        { label: 'Evidence (redacted)', key: 'evidence' }, { label: 'Event', render: (e) => h('a', { href: '#', onclick: (ev) => { ev.preventDefault(); eventDrawer(e.event_id); } }, short(e.event_id, 14)) }], rows) : empty('No matches in this scope.', 'The indicator is listed in a feed but did not appear in the selected range.'),
      rows.length < d.total ? h('button', { onclick: async () => { const more = await load(rows.length); rows = rows.concat(more.evidence); draw(); } }, `Show ${Math.min(PAGE, d.total - rows.length)} more`) : null);
    draw();
    const live = d.feed; const al0 = d.allowlist[0];
    const fe = (e) => h('div', {}, h('b', {}, e.feed), ` · confidence ${e.confidence}`, e.expired ? h('span', { class: 'badge b-high' }, 'expired') : null, e.expires_ts && !e.expires_ts.startsWith('1970') ? h('span', { class: 'muted small' }, ` · expires ${ftime(e.expires_ts)}`) : null,
      e.description ? h('div', { class: 'small' }, e.description) : null, e.reference && /^https?:\/\//.test(e.reference) ? h('div', { class: 'small' }, h('a', { href: e.reference, target: '_blank', rel: 'noopener noreferrer' }, e.reference)) : null, tags(e.tags));
    put(body, h('h4', {}, TI.EVIDENCE_KINDS.feed.label), h('p', { class: 'small muted' }, TI.EVIDENCE_KINDS.feed.note), live.length ? h('div', {}, live.map(fe)) : h('div', { class: 'notice' }, 'This indicator is not in any feed any more' + (d.withdrawn_from.length ? ` (withdrawn from ${d.withdrawn_from.join(', ')})` : '') + '. The matches below were recorded while it was listed.'),
      h('h4', {}, 'Allowlist'), al0 ? h('div', {}, h('span', { class: 'badge b-muted' }, 'allowlisted'), ` ${al0.reason} (by ${al0.created_by}, ${ftime(al0.created_ts)}) · applies to all assets`) : h('div', { class: 'muted' }, 'Not allowlisted'),
      can('allowlist') ? h('div', { class: 'row' }, al0 ? [h('button', { onclick: () => tiAllowModal({ ioc_type: x.ioc_type, value: x.ioc_value, reason: al0.reason, edit: true }, () => { closeDrawer(); render(); }) }, 'Edit reason'), h('button', { onclick: () => tiAllowModal({ ioc_type: x.ioc_type, value: x.ioc_value, reason: al0.reason, remove: true }, () => { closeDrawer(); render(); }) }, 'Remove from allowlist')]
        : h('button', { class: 'danger', onclick: () => tiAllowModal({ ioc_type: x.ioc_type, value: x.ioc_value }, () => { closeDrawer(); render(); }) }, 'Allowlist (false positive)…')) : null,
      h('h4', {}, TI.EVIDENCE_KINDS.observed.label), h('p', { class: 'small muted' }, TI.EVIDENCE_KINDS.observed.note + ' ' + TI.EVIDENCE_KINDS.match.note), box);
  });
}

// Allowlist add / edit / remove. Adding or changing an entry suppresses findings, so it states the scope and asks for an explicit confirmation; the server requires it too.
function tiAllowModal(spec, done) {
  const title = spec.remove ? 'Remove from allowlist' : spec.edit ? 'Edit allowlist entry' : 'Allowlist an indicator';
  modal(title, (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' });
    const type = h('select', { 'aria-label': 'Indicator type', disabled: !!spec.value }, ['ip', 'domain', 'hash'].map((t) => h('option', { value: t, selected: t === (spec.ioc_type || 'ip') }, TI.TYPE_LABEL[t])));
    const value = h('input', { 'aria-label': 'Indicator value', placeholder: '203.0.113.7, evil.example or a SHA-256', value: spec.value || '', readonly: !!spec.value, autocomplete: 'off' });
    const reason = h('textarea', { 'aria-label': 'Reason', rows: 3, maxlength: 500, placeholder: 'Why is this a false positive? (required, kept in the audit log)' }, spec.reason || '');
    const ack = h('input', { type: 'checkbox', 'aria-label': 'I understand' }); const go1 = h('button', { class: spec.remove ? 'primary' : 'danger', disabled: !spec.remove }, spec.remove ? 'Remove entry' : spec.edit ? 'Save reason' : 'Allowlist');
    if (!spec.remove) { ack.addEventListener('change', () => { go1.disabled = !ack.checked; }); }
    go1.addEventListener('click', async () => {
      err.textContent = ''; go1.disabled = true;
      try {
        const body = spec.remove ? { ioc_type: spec.ioc_type, value: spec.value, remove: true } : { ioc_type: type.value, value: value.value.trim(), reason: reason.value.trim(), confirm: true };
        const r = await api('/ti/allowlist', { method: 'POST', body }); toast(r.action === 'removed' ? 'Removed from the allowlist' : r.action === 'unchanged' ? 'No change' : 'Allowlist saved'); close(); done();
      } catch (e) { err.textContent = e.message; go1.disabled = spec.remove ? false : !ack.checked; }
    });
    put(b, spec.remove ? h('p', {}, `Matches for ${spec.value} reappear on the dashboard now and alerts resume within a minute.`) : h('div', {}, h('label', { class: 'fl' }, 'Type', type), h('label', { class: 'fl' }, 'Value', value), h('label', { class: 'fl' }, 'Reason', reason),
      h('ul', { class: 'plain' }, TI.allowlistLines(spec.ioc_type || 'ip', spec.value || 'this indicator').map((l) => h('li', {}, l))), h('p', { class: 'small muted' }, TI.SCOPE_NOTE), h('label', { class: 'row' }, ack, 'I understand this hides the indicator’s matches on every asset')),
      err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
  });
}

// Add or update a feed (administrators). The file is read in the browser and sent to the API; nothing is fetched from a URL.
function tiImportModal(prefill, done) {
  modal(prefill ? `Update feed “${prefill}”` : 'Add a feed', (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' }); const result = h('div', {}); let format = 'text';
    const feed = h('input', { 'aria-label': 'Feed name', value: prefill || '', placeholder: 'e.g. abuse-ch-ips', autocomplete: 'off', maxlength: 60 });
    const source = h('input', { 'aria-label': 'Source note', placeholder: 'Where this data came from (optional)', maxlength: 200 });
    const fmt = h('select', { 'aria-label': 'Format', onchange: (e) => { format = e.target.value; help.textContent = TI.FORMAT_HELP[format]; } }, Object.entries(TI.FORMAT_LABEL).map(([v, l]) => h('option', { value: v, selected: v === format }, l)));
    const text = h('textarea', { 'aria-label': 'Indicators', rows: 7, placeholder: 'Paste indicators here, or choose a file', spellcheck: 'false' });
    const help = h('pre', { class: 'small' }, TI.FORMAT_HELP[format]);
    const file = h('input', { type: 'file', 'aria-label': 'Indicator file', accept: '.json,.csv,.txt,.list,.ioc,text/plain,application/json,text/csv', onchange: async (e) => { const fl = e.target.files[0]; if (!fl) return; if (fl.size > TI.MAX_UPLOAD_CHARS * 2) { err.textContent = 'That file is too large. Split it into several uploads.'; return; } text.value = await fl.text(); format = TI.formatForFile(fl.name); fmt.value = format; help.textContent = TI.FORMAT_HELP[format]; err.textContent = ''; } });
    const replace = h('input', { type: 'checkbox', 'aria-label': 'Replace' }); const partial = h('input', { type: 'checkbox', 'aria-label': 'Import valid rows only' });
    const go1 = h('button', { class: 'primary' }, 'Import');
    go1.addEventListener('click', async () => {
      err.textContent = ''; result.replaceChildren(); const bad = TI.checkUpload({ feed: feed.value.trim(), text: text.value }); if (bad) { err.textContent = bad; return; }
      const built = TI.importBody({ feed: feed.value, format, text: text.value, source: source.value, replace: replace.checked, partial: partial.checked }); if (built.error) { err.textContent = built.error; return; }
      go1.disabled = true; go1.textContent = 'Importing…';
      try {
        const r = await api('/ti/iocs', { method: 'POST', body: built.body });
        put(result, h('div', { class: 'notice', role: 'status' }, h('b', {}, r.status === 'partial' ? 'Imported with rejections. ' : 'Imported. '), TI.importSummary(r), ' ', r.note), tiErrorTable(r.errors)); go1.textContent = 'Import again'; go1.disabled = false; done();
      } catch (e) {
        err.textContent = e.message; if (e.errors) put(result, tiErrorTable(e.errors, e.rejected)); go1.textContent = 'Import'; go1.disabled = false;
      }
    });
    put(b, h('label', { class: 'fl' }, 'Feed name', feed), h('label', { class: 'fl' }, 'Source note', source), h('label', { class: 'fl' }, 'File', file), h('label', { class: 'fl' }, 'Format', fmt), h('label', { class: 'fl' }, 'Indicators', text), h('details', {}, h('summary', {}, 'Format example'), help),
      h('label', { class: 'row' }, replace, 'Replace the feed'), h('div', { class: 'small muted' }, 'Withdraws indicators of this feed that the file no longer lists.'), h('label', { class: 'row' }, partial, 'Import valid rows only'), h('div', { class: 'small muted' }, 'Without this, nothing is imported if any row is invalid.'),
      h('p', { class: 'small muted' }, 'Types matched: IP address (IPv4), domain, MD5 or SHA-256 hash. Importing the same file again changes nothing. ' + TI.NO_FETCH_NOTE), err, result, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Close')));
  });
}
// Add or edit an automatic feed (administrators). Only the NAME of a secret is entered: the credential itself lives in the Kubernetes secret siem-ti-feeds and is read by the feeds-worker.
function tiSourceModal(feed, done) {
  const editing = !!feed; const a = (feed && feed.auto) || {};
  modal(editing ? `Edit automatic feed “${feed.feed}”` : 'Add an automatic feed', (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' }); const result = h('div', {});
    const inp = (label, attrs) => h('input', { 'aria-label': label, autocomplete: 'off', ...attrs });
    const name = inp('Feed name', { value: editing ? feed.feed : '', placeholder: 'e.g. abuse-ch-ips', maxlength: 60, readonly: editing });
    const url = inp('Feed address', { value: '', placeholder: editing ? `${a.url || ''} (leave blank to keep)` : 'https://feeds.example.net/list.txt', maxlength: 2000 });
    const format = h('select', { 'aria-label': 'Format' }, Object.entries(TI.FORMAT_LABEL).map(([v, l]) => h('option', { value: v, selected: v === (a.format || 'text') }, l)));
    const type = h('select', { 'aria-label': 'Indicator type' }, TI.TYPE_MODE_OPTIONS.map(([v, l]) => h('option', { value: v, selected: v === (a.ioc_type || 'auto') }, l)));
    const every = h('select', { 'aria-label': 'Refresh interval' }, TI.intervalChoices(a.interval_h, a.interval_min).map(([v, l]) => h('option', { value: String(v), selected: String(v) === TI.intervalValue(a.interval_h || 24, a.interval_min) }, l)));
    const conf = inp('Default confidence', { type: 'number', min: 0, max: 100, value: String(a.default_confidence ?? 50) }); const exp = inp('Expire after days', { type: 'number', min: 0, max: 1825, value: String(a.expire_days || 0) });
    const tags = inp('Tags', { value: (a.tags || []).join(', '), placeholder: 'osint, c2' }); const desc = inp('Description', { value: a.description || '', maxlength: 300 });
    const env = inp('Credential name', { value: a.credential ? a.credential.env : '', placeholder: 'optional, e.g. TI_FEED_ABUSECH' });
    const hdr = h('select', { 'aria-label': 'Credential header' }, TI.AUTH_HEADERS.map((v) => h('option', { value: v, selected: v === ((a.credential && a.credential.header) || 'Authorization') }, v)));
    const repl = h('input', { type: 'checkbox', 'aria-label': 'Replace mode', checked: !!a.replace_mode }); const on = h('input', { type: 'checkbox', 'aria-label': 'Enabled', checked: editing ? !!a.enabled : true });
    const go1 = h('button', { class: 'primary' }, editing ? 'Save changes' : 'Save and sync');
    go1.addEventListener('click', async () => {
      err.textContent = ''; result.replaceChildren();
      const form = { feed: name.value, url: url.value, format: format.value, ioc_type: type.value, interval_h: every.value, default_confidence: conf.value, expire_days: exp.value, tags: tags.value, description: desc.value, auth_env: env.value, auth_header: hdr.value, replace_mode: repl.checked, enabled: on.checked };
      const bad = TI.checkSource(form, editing); if (bad) { err.textContent = bad; return; }
      go1.disabled = true;
      try {
        const r = await api('/ti/sources', { method: 'POST', body: TI.sourceBody(form, editing) });
        put(result, h('div', { class: 'notice', role: 'status' }, h('b', {}, r.action === 'created' ? 'Saved. ' : 'Updated. '), r.note), (r.warnings || []).map((w) => h('div', { class: 'notice state err', role: 'status' }, w))); go1.textContent = 'Saved'; done();
      } catch (e) { err.textContent = e.message; if (e.errors && e.errors.length > 1) put(result, h('ul', { class: 'plain' }, e.errors.map((x) => h('li', {}, `${x.field}: ${x.error}`)))); go1.disabled = false; }
    });
    put(b, h('label', { class: 'fl' }, 'Feed name', name), h('label', { class: 'fl' }, 'Address (https only)', url), h('div', { class: 'row' }, h('label', { class: 'fl' }, 'Format', format), h('label', { class: 'fl' }, 'Indicators are', type), h('label', { class: 'fl' }, 'Refresh', every)),
      h('div', { class: 'row' }, h('label', { class: 'fl' }, 'Default confidence (0-100)', conf), h('label', { class: 'fl' }, 'Expire after (days, 0 = never)', exp)), h('label', { class: 'fl' }, 'Tags added to every indicator', tags), h('label', { class: 'fl' }, 'Description', desc),
      h('h4', {}, 'Credential (optional)'), h('p', { class: 'small muted' }, TI.SECRET_NOTE), h('div', { class: 'row' }, h('label', { class: 'fl' }, 'Name of the secret key', env), h('label', { class: 'fl' }, 'Sent in header', hdr)),
      h('label', { class: 'row' }, repl, 'Replace mode'), h('div', { class: 'small muted' }, 'Withdraws indicators the feed no longer lists. A download that would withdraw more than half of a feed is refused as truncated.'),
      h('label', { class: 'row' }, on, 'Enabled'), h('div', { class: 'small muted' }, 'Downloads are made by the feeds-worker, never by your browser or the console. The address is checked against internal and cloud-metadata addresses before every connection, redirects are limited, and the size and time are capped. ' + 'Invalid rows are rejected, duplicates merged, and a failed or suspicious download never changes the indicators already loaded.'),
      err, result, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Close')));
  });
}
function tiStopModal(feed, done) {
  modal(`Stop automatic sync of “${feed.feed}”`, (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' }); const typed = h('input', { autocomplete: 'off', 'aria-label': 'Type the feed name to confirm', placeholder: 'type the feed name here' }); const go1 = h('button', { class: 'danger', disabled: true }, 'Stop automatic sync');
    typed.addEventListener('input', () => { go1.disabled = !TI.confirmMatches(typed.value, feed.feed); });
    go1.addEventListener('click', async () => { err.textContent = ''; go1.disabled = true; try { await api('/ti/sources/remove', { method: 'POST', body: { feed: feed.feed, confirm: typed.value.trim() } }); toast('Automatic sync stopped'); close(); done(); } catch (e) { err.textContent = e.message; go1.disabled = false; } });
    put(b, h('ul', { class: 'plain' }, ['The settings are removed and nothing is downloaded any more.', 'The indicators already loaded stay active and keep matching. Use “Remove indicators” to withdraw them.', 'The change is recorded in the audit log.'].map((l) => h('li', {}, l))), h('label', { class: 'fl' }, `Type ${feed.feed} to confirm`, typed), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
    typed.focus();
  });
}
function tiErrorTable(errors, total) {
  if (!errors || !errors.length) return null;
  return h('div', {}, h('p', { class: 'small' }, `Rejected indicators${total && total > errors.length ? ` (first ${errors.length} of ${total})` : ''}:`), table([{ label: 'Where', key: 'at' }, { label: 'Value', render: (x) => h('span', { class: 'mono' }, x.value) }, { label: 'Problem', key: 'error' }], errors));
}
function tiRemoveModal(feed, done) {
  modal(`Remove feed “${feed.feed}”`, (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' }); const typed = h('input', { autocomplete: 'off', 'aria-label': 'Type the feed name to confirm', placeholder: 'type the feed name here' }); const go1 = h('button', { class: 'danger', disabled: true }, 'Remove feed');
    typed.addEventListener('input', () => { go1.disabled = !TI.confirmMatches(typed.value, feed.feed); });
    go1.addEventListener('click', async () => { err.textContent = ''; go1.disabled = true; try { const r = await api('/ti/feeds/remove', { method: 'POST', body: { feed: feed.feed, confirm: typed.value.trim() } }); toast(`Removed ${feed.feed} (${r.withdrawn} indicators withdrawn)`); close(); done(); } catch (e) { err.textContent = e.message; go1.disabled = false; } });
    put(b, h('ul', { class: 'plain' }, TI.removeLines(feed.feed, feed.indicators).map((l) => h('li', {}, l))), h('label', { class: 'fl' }, `Type ${feed.feed} to confirm`, typed), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
    typed.focus();
  });
}

// ------------------------------------------------------------------ FIM
function fim(f) {
  if (f.change) return changePage(f, { setF, href, header: head });
  // a link that filters the change list opens the list; otherwise the page starts with what is and is not being checked
  const ftab = ['monitoring', 'changes', 'baseline'].includes(f.tab) ? f.tab : (f.q || f.dir || f.type || f.review || f.severity) ? 'changes' : f.state ? 'baseline' : 'monitoring';
  const out = h('div', {}); const c = { ...common(f), q: f.q, severity: f.severity };
  const typeSel = h('label', {}, 'Change type', h('select', { onchange: (e) => setF({ type: e.target.value }) }, [['', 'Any'], ['created', 'Created'], ['modified', 'Modified'], ['deleted', 'Deleted']].map(([v, l]) => h('option', { value: v, selected: (f.type || '') === v }, l))));
  const reviewSel = h('label', {}, 'Review', h('select', { onchange: (e) => setF({ review: e.target.value, tab: 'changes', offset: '' }) }, [['', 'Any'], ['unknown', 'Not reviewed'], ['unexplained', 'Unexplained'], ['approved', 'Approved']].map(([v, l]) => h('option', { value: v, selected: (f.review || '') === v }, l))));
  out.append(head('Integrity Monitoring', 'Which files are checked, what changed, and what is not known. File metadata and SHA-256 only: file contents are never collected.'), toolbar(f, { extra: [typeSel, reviewSel], searchHint: 'path contains…' }));
  const kp = h('div', {}), tr = h('div', {}), dr = h('div', {}), body = h('div', {}), ty = h('div', {});
  out.append(tabsBar({ ...f, tab: ftab }, [['monitoring', 'Monitoring status'], ['changes', 'Changed files'], ['baseline', 'Baseline status']]), body);
  if (ftab === 'monitoring') body.append(monitoringPanel(f, { href }));
  else out.insertBefore(h('div', {}, kp, h('div', { class: 'grid g21' }, panel('fim.trend', 'Changes over time', tr), panel('fim.types', 'Change types', ty)), h('div', { class: 'grid' }, panel('fim.paths', 'Hot directories', dr))), out.querySelector('.tabs'));
  if (ftab !== 'monitoring') section(kp, () => api('/dashboards/fim' + qs(c)), (d) => {
    tr.replaceChildren(lineChart(d.trend, { order: ['created', 'modified', 'deleted'], bucket: d.range.bucket, onSelect: timeSel(f) }) || empty('No file changes in this range.', 'Baseline events are not counted as changes.'));
    ty.replaceChildren(donut(sumBy(d.trend, ['created', 'modified', 'deleted']), { colorFn: (i) => BAND_COLORS[i.k], onClick: (i) => setF({ type: i.k, tab: 'changes' }) }) || empty('No changes.'));
    dr.replaceChildren(barList(d.dirs, { onClick: (i) => setF({ dir: i.k, tab: 'changes' }) }) || empty('No changes.'));
    const k = d.kpis; return h('div', { class: 'kpis' }, kpi('Changes', Number(k.changes)), kpi('Modified', Number(k.modified)), kpi('Created', Number(k.created)), kpi('Deleted', Number(k.deleted)), kpi('Critical-path changes', Number(k.critical), null, null, k.critical ? 'b-critical' : ''), kpi('Assets with changes', Number(k.drift_assets)), kpi('Monitored files', k.monitored, `${k.monitored_assets} assets`));
  });
  const fileHist = (x) => drawer('File history', async (b) => {
    const d = await api('/fim/history' + qs({ asset: x.asset_id, path: x.path }));
    put(b, kv({ Path: x.path, Asset: x.hostname || x.asset_id }), h('p', { class: 'muted' }, 'Only hashes and metadata are stored. Attribution "owner_only" means the file owner is known but the modifying process is not (polling FIM).'),
      table([{ label: 'Time', render: (e) => ftime(e.ts) }, { label: 'Change', key: 'change_type' }, { label: 'Old SHA-256', render: (e) => h('span', { class: 'mono' }, short(e.old_sha256, 16)) }, { label: 'New SHA-256', render: (e) => h('span', { class: 'mono' }, short(e.new_sha256, 16)) }, { label: 'Mode', render: (e) => `${e.old_mode || '—'} → ${e.new_mode || '—'}` }, { label: 'Owner', render: (e) => e.new_owner || e.old_owner }, { label: 'Attribution', key: 'attribution' }, { label: 'Sev', render: (e) => (e.severity ? levelBadge(e.severity) : '') }], d.rows, { onRow: (e) => eventDrawer(e.event_id) }));
  });
  if (ftab === 'changes') {
    const list = h('div', {}); body.append(panel('fim.changes', 'Changed files', list));
    section(list, () => api('/fim/changes' + qs({ ...c, type: f.type, dir: f.dir, review: f.review, limit: 25, offset: f.offset, sort: f.sort, order: f.order })), (d) => d.rows.length ? h('div', {}, table([
      { label: 'Time', sort: 'ts', render: (x) => ftime(x.ts) }, { label: 'Path', sort: 'path', render: (x) => h('span', { class: 'mono' }, x.path) }, { label: 'Change', render: (x) => h('span', { class: 'badge b-' + (x.change_type === 'deleted' ? 'high' : x.change_type === 'created' ? 'ok' : 'medium') }, x.change_type) },
      { label: 'Old → new SHA-256', render: (x) => h('span', { class: 'mono' }, `${short(x.old_sha256, 8) || '—'} → ${short(x.new_sha256, 8) || '—'}`) }, { label: 'Owner / user', render: (x) => x.new_owner || x.old_owner || x.user }, { label: 'Asset', sort: 'asset_id', render: (x) => x.hostname }, { label: 'Sev', sort: 'severity', render: (x) => (x.severity ? levelBadge(x.severity) : '') }, { label: 'Review', render: (x) => { const [tone, label] = IM.reviewInfo(x.review); return h('span', { class: 'badge ' + tone }, label); } }, { label: '', render: (x) => demoTag(x) }],
      d.rows, { onRow: (x) => go('fim', { change: x.event_id, range: f.range }), sort: sortOf(f, 'ts'), onSort: onSort(f) }), pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }))) : null, 'No file change record matches. This does not show that no file changed: check Monitoring status for what is actually being checked.');
  } else if (ftab === 'baseline') {
    const list = h('div', {}); body.append(panel('fim.baseline', 'Baseline status', list, h('select', { 'aria-label': 'State', onchange: (e) => setF({ state: e.target.value }) }, [['', 'All states'], ['drifted', 'Differs from baseline'], ['deleted', 'Deleted'], ['in_baseline', 'Matches baseline'], ['no_baseline', 'No baseline'], ['not_comparable', 'Cannot compare content']].map(([v, l]) => h('option', { value: v, selected: (f.state || '') === v }, l)))));
    section(list, () => api('/fim/baseline' + qs({ asset: f.asset, q: f.q, demo: f.demo, state: f.state, sort: f.sort, order: f.order })), (d) => d.rows.length ? table([
      { label: 'Path', sort: 'path', render: (x) => h('span', { class: 'mono' }, x.path) }, { label: 'Asset', render: (x) => x.hostname }, { label: 'State (last report)', render: (x) => { const [tone, label] = IM.baselineInfo(x.state); return h('span', { class: 'badge ' + tone }, label); } },
      { label: 'Baseline SHA-256', render: (x) => h('span', { class: 'mono' }, short(x.baseline_sha, 12) || '—') }, { label: 'Current SHA-256', render: (x) => h('span', { class: 'mono' }, short(x.current_sha, 12) || '—') }, { label: 'Changes', sort: 'changes', key: 'changes' }, { label: 'Last change', sort: 'last_change', render: (x) => (x.changes ? ftime(x.last_change) : '—') }],
      d.rows, { onRow: fileHist, sort: sortOf(f, 'last_change'), onSort: onSort(f) }) : null, 'No file record matches. This does not show that files are unchanged: check Monitoring status.');
  }
  return out;
}

// ------------------------------------------------------------------ vulnerabilities
// the active identifier filter, always visible and removable, with the status it is combined with
function vulnCveBar(f, pc) {
  const st = C.statusOf(f); const ok = pc && pc.ok;
  return h('div', { class: 'notice', role: 'status', 'aria-label': 'Identifier filter' }, h('b', {}, ok ? `Findings for ${C.kindLabel(pc.kind)} ` : 'Identifier filter: '), h('span', { class: 'mono' }, String(f.cve).slice(0, 140)), ok ? h('span', { class: 'muted' }, ' (exact identifier match; an advisory id and a CVE id are different identifiers). ') : ' ',
    h('span', { class: 'muted' }, `Status: ${C.statusLabel(st)}. `), st !== 'all' && ok ? h('button', { class: 'lnk', onclick: () => setF({ status: 'all' }) }, 'Show all statuses') : null, ' ', h('button', { class: 'lnk', onclick: () => setF({ cve: '' }) }, 'Remove this filter'));
}
// why a CVE or advisory id shows no findings (GET /vuln/cve): measured, never invented
function vulnCveExplain(x, id) {
  if (!x) return h('div', { class: 'state' }, h('div', {}, `No findings match ${id} with the current filters.`), h('div', { class: 'muted' }, 'The explanation could not be loaded. Try all statuses, or remove the identifier filter.'), h('div', { class: 'row' }, h('button', { onclick: () => setF({ status: 'all' }) }, 'Show all statuses'), h('button', { onclick: () => setF({ cve: '' }) }, 'Remove this filter')));
  const tone = C.CODE_TONE[x.code] || 'medium';
  return h('div', { class: 'state' + (tone === 'high' ? ' err' : ''), role: 'status' }, h('div', {}, h('b', {}, x.title)), h('div', { class: 'muted' }, x.text),
    x.advisory ? h('div', { class: 'small muted' }, `Advisory: ${x.advisory.packages}${x.advisory.sources && x.advisory.sources.length ? ' · ' + x.advisory.sources.join(', ') : ''}${x.advisory.updated ? ' · feed updated ' + x.advisory.updated : ''}.`) : null,
    x.installed && x.installed.examples && x.installed.examples.length ? h('div', { class: 'small muted' }, 'Installed: ', x.installed.examples.map((e) => `${e.hostname} ${e.package} ${e.version} (${e.affected ? 'affected' : 'not affected'})`).join('; ')) : null,
    x.related && x.related.length ? h('div', { class: 'small' }, h('span', { class: 'muted' }, 'Related identifiers (different records, not the same finding): '), x.related.map((r) => h('button', { class: 'lnk mono', onclick: () => setF({ cve: r.id, status: 'all' }) }, r.id + ' '))) : null,
    h('div', { class: 'row' }, (x.actions || []).map((a) => h('button', { onclick: () => setF(a.set) }, a.label)), x.advisory && x.advisory.packages ? h('a', { class: 'btn', href: packageHref({ name: x.advisory.packages.split(', ')[0] }) }, 'Open the package view') : null, h('button', { onclick: () => setF({ cve: '' }) }, 'Remove the identifier filter')));
}
function vulnerabilities(f) {
  const out = h('div', {}); const pc = f.cve ? C.parseCveParam(f.cve) : null; const c = C.vulnQuery(f);
  const mk = (name, opts) => h('label', {}, name, h('select', { onchange: (e) => setF({ [name.toLowerCase()]: e.target.value }) }, opts.map(([v, l]) => h('option', { value: v, selected: (name === 'Status' ? C.statusOf(f) : (f[name.toLowerCase()] || '')) === v }, l))));
  out.append(head('Vulnerability Detection', 'Software inventory correlated with the CVE feed. Findings auto-resolve when absent from the newest inventory scan.'),
    toolbar(f, { noRange: true, searchHint: 'CVE, package, host…', extra: [mk('Severity', [['', 'Any'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']]), mk('Status', C.STATUS_OPTIONS), mk('Scope', [['', 'All'], ['host', 'Hosts'], ['image', 'Images']]),
      h('label', {}, 'Exploited', h('select', { onchange: (e) => setF({ exploited: e.target.value }) }, [['', 'Any'], ['1', 'Known exploited']].map(([v, l]) => h('option', { value: v, selected: (f.exploited || '') === v }, l))))] }));
  if (f.cve) out.append(vulnCveBar(f, pc));
  if (pc && !pc.ok) { const iv = C.invalidInfo(pc); out.append(panel('vu.findings', 'Findings', h('div', { class: 'state err', role: 'alert' }, h('div', {}, iv.title), h('div', { class: 'muted' }, iv.text), h('div', { class: 'muted' }, iv.hint), h('div', { class: 'row' }, h('button', { onclick: () => setF({ cve: '' }) }, 'Remove the identifier filter'), h('a', { class: 'btn', href: href('vulnerabilities', {}) }, 'All findings'))))); return out; }
  const kp = h('div', { class: 'sevenbox' }), sv = h('div', { class: 'mid' }), as = h('div', {}), list = h('div', {});
  out.append(kp, h('div', { class: 'grid g2 even' }, panel('vu.severity', 'Severity distribution', sv), panel('vu.assets', 'Most exposed assets', as)), panel('vu.findings', 'Findings', list));
  section(kp, () => api('/dashboards/vulnerabilities' + qs(c)), (d) => {
    const colors = { critical: 'crit', high: 'high', medium: 'med', low: 'low' };
    sv.replaceChildren(donut(d.severity.sort((a, b) => Object.keys(colors).indexOf(a.k) - Object.keys(colors).indexOf(b.k)), { onClick: (i) => setF({ severity: i.k }), colorFn: (i) => `var(--${colors[i.k]})` }) || empty('No active findings.', 'Findings appear after the next software inventory scan.'));
    as.replaceChildren(barList(d.assets, { onClick: (i) => setF({ asset: i.k }) }) || empty('None'));
    const k = d.kpis; return h('div', { class: 'kpis kpis-7' }, kpi('Active findings', Number(k.active)), kpi('Critical', Number(k.critical), null, null, k.critical ? 'b-critical' : ''), kpi('High', Number(k.high)), kpi('Known exploited', Number(k.exploited), 'CISA-KEV-style flag from feed', null, k.exploited ? 'b-high' : ''), kpi('Patch available', Number(k.patchable)), kpi('Median age', (k.median_age_days || 0) + ' d'), kpi('Assets affected', Number(k.assets)));
  });
  section(list, async () => { const d = await api('/vuln/findings' + qs({ ...c, limit: 25, offset: f.offset, sort: f.sort, order: f.order })); if (c.cve && !d.rows.length) d.explain = await api('/vuln/cve' + qs(c)).catch(() => null); return d; }, (d) => d.rows.length ? h('div', {}, table([
    { label: 'CVE', render: (x) => h('span', {}, ent('cve', x.cve_id), ' ', demoTag(x)) }, { label: 'Severity', sort: 'severity', render: (x) => sevBadge(x.severity) }, { label: 'Fix', render: (x) => h('a', { class: 'small', href: href('remediation', { id: x.finding_id }), onclick: (e) => e.stopPropagation() }, 'Guide') }, { label: 'CVSS', sort: 'cvss', render: (x) => (Number(x.cvss) > 0 ? x.cvss : h('span', { class: 'muted' }, 'not recorded')) }, { label: 'Package', sort: 'package', render: (x) => `${x.package} ${x.installed}` }, { label: 'Fixed in', render: (x) => x.fixed_version || '—' },
    { label: 'Where', sort: 'asset_id', render: (x) => x.scope === 'image' ? h('span', {}, h('span', { class: 'tag' }, 'image'), x.image) : x.hostname }, { label: 'Exploit', render: (x) => (x.exploit_known ? h('span', { class: 'badge b-high' }, 'known') : '—') }, { label: 'Age', sort: 'age_days', render: (x) => x.age_days + 'd' }, { label: 'Status', render: (x) => h('span', { class: 'badge b-' + (x.status === 'resolved' ? 'ok' : 'muted') }, x.status) }],
    d.rows, { onRow: (x) => vulnDrawer(x.finding_id), sort: sortOf(f, 'cvss'), onSort: onSort(f) }), h('div', { class: 'row export-row flush' }, exportButton('/vuln/findings', { ...c, sort: f.sort, order: f.order })), pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }))) : (c.cve ? vulnCveExplain(d.explain, c.cve) : null) || empty('No findings match the filters.', f.q ? h('span', {}, 'Looking for a package? ', h('a', { href: packageHref({ name: f.q, asset: f.asset }) }, `Open “${f.q}” in the package view`), ' to see where it is installed, which versions, and whether CVE data covers it.') : undefined));
  return out;
}
function vulnDrawer(id) {
  fullPageFor('#/open?panel=finding&id=' + encodeURIComponent(id));
  drawer('Finding', async (body) => {
    const d = await api('/vuln/findings/' + id); const x = d.finding;
    put(body, h('div', { class: 'row' }, sevBadge(x.severity), h('b', {}, x.cve_id), x.exploit_known ? h('span', { class: 'badge b-high' }, 'known exploited') : null, demoTag(x)), h('p', {}, x.description),
      kv({ Package: `${x.package} ${x.installed}`, 'Fixed version': x.fixed_version || 'none known', CVSS: Number(x.cvss) > 0 ? x.cvss : 'not recorded', Where: x.scope === 'image' ? `image ${x.image} on ${x.asset_id}` : x.hostname, Status: x.status + (x.status === 'resolved' && !x.manual_status ? ' (no longer detected in latest scan)' : ''), 'First seen': ftime(x.first_seen), 'Last seen': ftime(x.last_seen), Age: x.age_days + ' days', Source: `${x.source} (published ${ftime(x.source_ts)})`, References: x.refs.map((r) => h('div', {}, h('a', { href: r, target: '_blank', rel: 'noopener noreferrer' }, r))), Note: x.note }),
      h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary', onclick: () => { closeDrawer(); go('remediation', { id }); } }, 'Guided remediation'),
        can('finding_status') ? h('button', { type: 'button', onclick: () => statusDialog(d, () => { closeDrawer(); render(); }) }, 'Change remediation status…') : null),
      h('h4', {}, 'Detection history'), table([{ label: 'Scan time', render: (e) => ftime(e.ts) }, { label: 'Installed', key: 'installed' }], d.detections), d.status_history.length ? h('div', {}, h('h4', {}, 'Status history'), table([{ label: 'When', render: (e) => ftime(e.updated_ts) }, { label: 'Status', key: 'status' }, { label: 'By', key: 'updated_by' }, { label: 'Note', key: 'note' }], d.status_history)) : null);
  });
}

// ------------------------------------------------------------------ containers
function containers(f) {
  const out = h('div', {}); const c = { ...common(f), q: f.q };
  out.append(head('Container Security', 'Docker hosts via the collector; image packages come from SBOM files (see docs)'), toolbar(f, { searchHint: 'name or image' }));
  const kp = h('div', {}), body = h('div', {}); const tab = f.tab || 'images';
  out.append(kp, tabsBar(f, [['images', 'Images & registries'], ['risks', 'Configuration risks'], ['runtime', 'Runtime events'], ['containers', 'Containers']]), body);
  const sev = h('div', {}), reg = h('div', {});
  section(kp, () => api('/dashboards/containers' + qs(c)), (d) => { const k = d.kpis; return h('div', { class: 'kpis' }, kpi('Running', Number(k.running), `${k.containers} total`), kpi('Images', Number(k.images)), kpi('Privileged', Number(k.privileged), null, href('containers', { tab: 'risks', check: 'CTR-001' }), k.privileged ? 'b-critical' : ''), kpi('With critical risk', Number(k.critical_risk_containers), null, href('containers', { tab: 'risks', severity: 'critical' })), kpi('Runtime alerts', Number(k.runtime_alerts), null, href('security-events', { q: '', demo: f.demo }))); });
  const riskTable = (rows) => table([{ label: 'Severity', render: (x) => sevBadge(x.severity) }, { label: 'Check', render: (x) => h('span', {}, h('span', { class: 'mono' }, x.check_id), ' ', demoTag(x)) }, { label: 'Title', key: 'title' }, { label: 'Resource', render: (x) => `${x.resource_kind} ${x.namespace ? x.namespace + '/' : ''}${x.resource_name}` }, { label: 'Evidence', key: 'evidence' }, { label: 'Fix', key: 'remediation' }, { label: 'Ref', key: 'reference' }, { label: 'First seen', render: (x) => ftime(x.first_seen) }], rows);
  if (tab === 'images') {
    const list = h('div', {}); body.append(h('div', { class: 'grid g2' }, panel('ct.images', 'Images', list), panel('ct.images', 'Registries', reg)));
    section(list, () => api('/containers/images' + qs({ ...c, registry: f.registry })), (d) => d.rows.length ? table([{ label: 'Image', render: (x) => h('span', {}, x.image, ' ', demoTag(x), x.mutable_tag ? h('span', { class: 'badge b-medium' }, 'mutable tag') : null) }, { label: 'Registry', render: (x) => h('button', { class: 'lnk', onclick: () => setF({ registry: x.registry }) }, x.registry) }, { label: 'Digest', render: (x) => h('span', { class: 'mono' }, short(x.digest.replace('sha256:', ''), 12)) }, { label: 'Packages', key: 'pkg_count' },
      { label: 'Vulns (crit/high/other)', render: (x) => x.pkg_count ? h('a', { href: href('vulnerabilities', { scope: 'image', image: x.image }) }, `${x.critical} / ${x.high} / ${x.other}`) : h('span', { class: 'muted' }, 'no SBOM') }, { label: 'Used by', render: (x) => x.used_by.join(', ') }], d.rows) : null, 'No images reported yet. Enable the docker collector profile or run the demo generator.');
    section(reg, () => api('/dashboards/containers' + qs(c)), (d) => donut(d.registries, { onClick: (i) => setF({ registry: i.k }), pie: true }));
  } else if (tab === 'risks') {
    const list = h('div', {}); body.append(panel('ct.risks', 'Configuration risks', list));
    section(list, () => api('/containers/risks' + qs({ severity: f.severity, check: f.check, name: f.name })), (d) => (d.rows.length ? riskTable(d.rows) : null), 'No container configuration risks found.');
  } else if (tab === 'runtime') {
    const list = h('div', {}); body.append(panel('ct.runtime', 'Runtime events', list));
    section(list, () => api('/containers/runtime' + qs({ ...c, asof: f.asof, limit: 50 })).then((d) => { noteWindow(d.as_of); setTimeout(restorePosition, 0); return d; }), (d) => d.rows.length ? fitTable([
      fit('ts', { label: 'Time', keep: true, render: (x) => ftime(x.ts) }), fit('severity', { label: 'Severity', keep: true, render: (x) => (x.severity ? levelBadge(x.severity) : '0') }), fit('hostname', { label: 'Host', prio: 1, render: (x) => x.hostname || x.asset_id }),
      fit('message', { label: 'Log message', flex: true, render: (x) => h('span', {}, msgLink(x), ' ', demoTag(x)) }), fit('description', { label: 'Detection', prio: 2, render: (x) => x.rule_description || '' })], d.rows, { onRow: (x) => eventDrawer(x.event_id) }) : null, 'No container runtime events in this range. Widen the time range, or check that the Docker collector is running.', 'Loading container events…');
  } else {
    const list = h('div', {}); body.append(panel('ct.workloads', 'Containers', list));
    section(list, () => api('/containers/inventory' + qs(c)), (d) => d.rows.length ? table([{ label: 'Name', render: (x) => h('span', {}, x.name, ' ', demoTag(x)) }, { label: 'Image', key: 'image' }, { label: 'State', key: 'state' }, { label: 'Flags', render: (x) => [x.privileged ? h('span', { class: 'badge b-critical' }, 'privileged') : null, x.run_as_root ? h('span', { class: 'badge b-medium' }, 'root') : null, x.host_network ? h('span', { class: 'badge b-medium' }, 'hostNet') : null, x.host_pid ? h('span', { class: 'badge b-high' }, 'hostPID') : null] }, { label: 'Mounts', render: (x) => x.mounts.join(', ') }], d.rows, { onRow: (x) => go('containers', { tab: 'risks', name: x.name }) }) : null, 'No containers reported.');
  }
  return out;
}

// ------------------------------------------------------------------ Kubernetes Security (docs/kubernetes.md)
// Read-only: every view comes from what the collector and the audit webhook reported. Nothing on this page changes a cluster; recommendations are text.
const k8sSev = (s) => h('span', { class: 'badge b-' + s, title: s + ' severity' }, K.sevText(s));
const k8sTone = (t) => 'b-' + ({ ok: 'ok', high: 'high', medium: 'medium', low: 'low' }[t] || 'muted');
const K8S_RESET = { kind: '', severity: '', flag: '', image: '', check: '', name: '', verb: '', resource: '', outcome: '', tag: '', user: '', offset: '', sort: '', order: '' };
const k8sTabs = (f, tab) => h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Kubernetes views' }, K.TABS.map(([id, label]) => h('button', { role: 'tab', 'aria-selected': tab === id ? 'true' : 'false', onclick: () => setF({ ...K8S_RESET, tab: id }) }, label)));
const k8sSel = (label, key, f, opts, tip) => h('label', { title: tip || null }, label, h('select', { 'aria-label': label, onchange: (e) => setF({ [key]: e.target.value }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[key] || '') === v }, l))));
const k8sTxt = (label, key, f, ph, w) => h('label', {}, label, h('input', { type: 'search', value: f[key] || '', placeholder: ph, 'aria-label': label, style: { width: (w || 120) + 'px' }, onkeydown: (e) => e.key === 'Enter' && setF({ [key]: e.target.value.trim() }), onchange: (e) => setF({ [key]: e.target.value.trim() }) }));
const k8sRes = (r) => `${r.cluster}/${r.namespace ? r.namespace + '/' : ''}${r.resource_kind || r.kind}/${r.resource_name || r.name}`;
const k8sImg = (p, max = 2) => { const parts = Array.isArray(p) ? p : []; return h('span', { class: 'imgs' }, parts.slice(0, max).map((x) => h('a', { class: 'mono', href: href('kubernetes', { tab: 'images', q: x.ref }), title: x.ref + (x.pinned ? '' : ' (no digest in the reference)'), onclick: (e) => e.stopPropagation() }, K.imageLine(x), ' ')), parts.length > max ? h('span', { class: 'muted small', title: parts.slice(max).map((x) => x.ref).join('\n') }, `+${parts.length - max} more`) : null); };

function kubernetes(f) {
  const out = h('div', {}); const tab = K.tabOf(f); const st = { data: null };
  const dashQ = () => qs({ range: f.range, from: f.from, to: f.to, demo: f.demo, cluster: f.cluster });
  const dash = () => api('/dashboards/kubernetes' + dashQ()).then((d) => { st.data = d; return d; });
  let first = dash(); const ready = first.then(() => true, () => false);          // one first fetch is shared by the overview and every tab, so empty states can say whether the collector is stale
  const clSel = h('label', {}, 'Cluster', h('select', { id: 'clsel', 'aria-label': 'Cluster', onchange: (e) => setF({ cluster: e.target.value, namespace: '' }) }, h('option', { value: '' }, 'All clusters')));
  const nsSel = h('label', {}, 'Namespace', h('select', { id: 'nssel', 'aria-label': 'Namespace', onchange: (e) => setF({ namespace: e.target.value }) }, h('option', { value: '' }, 'All namespaces')));
  api('/k8s/facets' + qs({ cluster: f.cluster })).then((d) => { const s = nsSel.querySelector('select'); d.namespaces.forEach((x) => s.append(h('option', { value: x.k, selected: f.namespace === x.k }, x.k))); }).catch(() => {});
  out.append(head('Kubernetes Security', 'Clusters, workloads, RBAC and audit events as reported by the read-only collector and the API-server audit webhook. Nothing here changes a cluster.'),
    toolbar(f, { extra: [clSel, nsSel], noAsset: true, searchHint: tab === 'images' ? 'image reference' : tab === 'rbac' ? 'binding, role or subject' : tab === 'audit' ? 'message or detection' : 'name, namespace or image' }));
  const kp = h('div', {}), body = h('div', {});
  out.append(panel('k8.kpis', 'Cluster overview', kp), k8sTabs(f, tab), body, h('p', { class: 'small muted' }, K.NOT_PROOF));
  section(kp, () => { if (first) { const p = first; first = null; return p; } return dash(); }, (d) => {
    const sel = clSel.querySelector('select'); if (sel.options.length === 1) d.cluster_names.forEach((x) => sel.append(h('option', { value: x, selected: f.cluster === x }, x)));
    const k = d.kpis; const T = (t, x) => href('kubernetes', { ...K8S_RESET, tab: t, cluster: f.cluster, namespace: f.namespace, ...x });
    const bad = d.clusters.filter((c) => c.freshness.state !== 'fresh');
    const clTable = d.clusters.length ? table([
      { label: 'Cluster', tip: 'The cluster name set on the collector (K8S_CLUSTER_NAME).', render: (c) => h('button', { class: 'lnk', onclick: () => setF({ cluster: c.cluster, namespace: '' }), title: 'Show only this cluster' }, c.cluster) },
      { label: 'Collection', tip: 'Inferred from the age of the newest inventory record; the collector sends no separate heartbeat.', render: (c) => { const [l, tone, why] = K.freshnessInfo(c.freshness, d.stale_after_min); return h('span', { title: why }, h('span', { class: 'badge ' + k8sTone(tone) }, l), ' ', h('span', { class: 'muted small' }, K.ageText(c.freshness.age_s))); } },
      { label: 'Last refresh', render: (c) => (c.last_refresh ? h('span', { title: ftimeFull(c.last_refresh) }, ftime(c.last_refresh)) : '—') },
      { label: 'Namespaces', render: (c) => c.namespaces }, { label: 'Workloads', render: (c) => c.workloads }, { label: 'RBAC bindings', render: (c) => c.bindings },
      { label: 'Collector', render: (c) => c.collector_version || h('span', { class: 'dim' }, 'not reported') },
      { label: 'Audit webhook', tip: 'Audit events need the API server to be configured to send them (docs/kubernetes.md).', render: (c) => h('span', { class: 'small', title: K.auditInfo(c.audit) }, c.audit.last_event ? `last ${K.ageText(Math.round((Date.now() - Date.parse(c.audit.last_event.replace(' ', 'T') + 'Z')) / 1000))}` : 'no events received') }], d.clusters) : null;
    return h('div', {},
      bad.length ? h('div', { class: 'notice state err', role: 'alert' }, h('b', {}, 'Collection problem. '), bad.map((c) => h('div', {}, `${c.cluster}: ${K.freshnessInfo(c.freshness, d.stale_after_min)[2]}`))) : null,
      d.clusters.length ? clTable : h('div', { class: 'notice' }, 'No cluster has reported yet. Deploy the Kubernetes collector (docs/kubernetes.md); until it enrols there is nothing to show and nothing is being monitored.'),
      h('div', { class: 'kpis' }, kpi('Clusters', Number(k.clusters), null, T('workloads', { cluster: '' })), kpi('Namespaces', Number(k.namespaces), null, T('workloads')),
        kpi('Workloads', Number(k.workloads), 'Pods + controllers', T('workloads')), kpi('Risky workloads', Number(k.risky_workloads), 'critical or high', T('workloads', { severity: 'critical,high' }), Number(k.risky_workloads) ? 'b-high' : ''),
        kpi('Configuration risks', Number(k.config_risks), 'workload settings', T('risks', { kind: 'workload' })), kpi('RBAC risks', Number(k.rbac_risks), null, T('risks', { kind: 'rbac' })),
        kpi('Audit events', Number(k.audit_events), 'in the time range', T('audit')), kpi('Images', Number(k.images), 'distinct references', T('images'))),
      h('p', { class: 'small muted' }, d.scope_note, ' ', d.health_note),
      h('details', {}, h('summary', {}, 'What this page does not know'), h('ul', { class: 'plain small' }, d.not_collected.map((x) => h('li', {}, x)))));
  }, 'No Kubernetes data.');
  const ctx = async (filtersActive) => { await ready; const d = st.data; return { filtered: filtersActive, nothingCollected: !d || !d.clusters.length, stale: !!d && d.clusters.some((c) => c.freshness.state !== 'fresh') }; };
  const staleNote = () => (st.data && st.data.clusters.some((c) => c.freshness.state !== 'fresh') ? h('div', { class: 'notice', role: 'status' }, 'A collector is stale or missing (see the overview). This list may be out of date.') : null);
  const emptyBox = (c, tabId) => { const e = K.emptyInfo(tabId, c); return h('div', { class: 'state' + (e.kind === 'stale' || e.kind === 'not_collected' ? ' err' : ''), role: 'status' }, h('div', {}, e.msg), h('div', { class: 'muted' }, e.hint), c.filtered ? h('button', { class: 'lnk', onclick: () => setF({ ...K8S_RESET, q: '', namespace: '' }) }, 'Clear the filters') : null); };
  const common2 = () => K.listQuery(tab, f);
  const sorter = (def, defDir) => ({ sort: { col: f.sort || def, dir: f.order || defDir }, onSort: (c) => setF({ sort: c, order: (f.sort || def) === c && (f.order || defDir) === 'asc' ? 'desc' : 'asc', offset: '' }) });
  const pg = (d) => h('div', {}, pager(d.total, d.limit, d.offset, (o) => setF({ offset: String(o) }), (n) => setF({ limit: String(n), offset: '' })), d.total_capped ? h('div', { class: 'small muted' }, 'More than 10,000 match: narrow the filters or time range.') : null);
  const box = h('div', {}); const bar = h('div', { class: 'toolbar', role: 'group', 'aria-label': 'Filters for this view' });
  const af = K.activeFilters(tab, f).length > 0;

  if (tab === 'workloads') {
    bar.append(k8sSel('Kind', 'kind', f, [['', 'Any kind'], ...K.KINDS.map((k) => [k, k])], K.TIPS.workload),
      k8sSel('Risk', 'severity', f, [['', 'Any risk'], ['critical,high', 'Critical or high'], ...K.SEVERITIES.map((s) => [s, s]), ['none', 'No findings']]),
      k8sSel('Security flag', 'flag', f, [['', 'Any'], ...Object.entries(K.FLAGS)]), k8sTxt('Image', 'image', f, 'text in image', 150));
    body.append(bar, panel('k8.inventory', 'Workload inventory', box));
    section(box, async () => { const c = await ctx(af); return { c, d: await api('/k8s/workloads' + qs(common2())) }; }, ({ c, d }) => {
      if (!d.rows.length) return emptyBox(c, 'workloads');
      return h('div', {}, staleNote(), table([
        { label: 'Workload', sort: 'name', tip: K.TIPS.workload, render: (x) => h('span', {}, h('b', {}, x.name), h('div', { class: 'muted small' }, x.kind, ' ', demoTag(x))) },
        { label: 'Namespace', sort: 'namespace', tip: K.TIPS.namespace, render: (x) => (x.namespace ? h('button', { class: 'lnk', onclick: (e) => { e.stopPropagation(); setF({ cluster: x.cluster, namespace: x.namespace }); } }, x.namespace) : h('span', { class: 'dim' }, '—')) },
        { label: 'Cluster', render: (x) => x.cluster },
        { label: 'Containers', tip: K.TIPS.containers, render: (x) => String(x.container_specs) + (x.kind === 'Pod' ? '' : ` · ${x.replicas} replica${x.replicas === 1 ? '' : 's'}`) },
        { label: 'Images', render: (x) => k8sImg(x.image_refs) },
        { label: 'Risk', sort: 'risk', render: (x) => (x.risks ? h('span', {}, k8sSev(x.worst), ' ', h('span', { class: 'muted small' }, `${x.risks} finding${x.risks === 1 ? '' : 's'}`)) : h('span', { class: 'muted' }, 'no findings')) },
        { label: 'Flags', render: (x) => h('span', { class: 'row' }, x.flags.map((fl) => h('span', { class: 'badge b-' + fl.severity, title: K.TIPS[{ privileged: 'privileged', host_network: 'hostNetwork', host_pid: 'hostPID', host_path: 'hostPath', run_as_root: 'root' }[fl.id]] || '' }, fl.label)), x.flags.length ? null : h('span', { class: 'dim' }, '—')) },
        { label: 'Last observed', sort: 'seen', render: (x) => h('span', { title: ftimeFull(x.ts) }, ftime(x.ts), x.stale ? h('span', { class: 'badge b-medium', title: d.note }, 'not seen recently') : null) }],
      d.rows, { onRow: (x) => k8sWorkloadDrawer(x, f), ...sorter('risk', 'asc') }), pg(d), h('p', { class: 'small muted' }, d.note));
    }, 'No workloads.');
  } else if (tab === 'risks') {
    bar.append(k8sSel('Severity', 'severity', f, [['', 'Any severity'], ['critical,high', 'Critical or high'], ...K.SEVERITIES.map((s) => [s, s])]), k8sSel('Kind of finding', 'kind', f, [['', 'All'], ['workload', 'Workload configuration'], ['rbac', 'RBAC']]), k8sTxt('Check id', 'check', f, 'K8S-001', 90), k8sTxt('Resource name', 'name', f, 'exact name', 130));
    body.append(bar, panel('k8.risks', 'Risk findings', box));
    section(box, async () => { const c = await ctx(af); return { c, d: await api('/k8s/risks' + qs(common2())) }; }, ({ c, d }) => {
      if (!d.rows.length) return emptyBox(c, 'risks');
      return h('div', {}, staleNote(), table([
        { label: 'Severity', sort: 'severity', render: (x) => k8sSev(x.severity) },
        { label: 'Finding', render: (x) => h('span', {}, x.title, h('div', { class: 'muted small mono' }, x.check_id, ' ', demoTag(x))) },
        { label: 'Affected resource', sort: 'resource', render: (x) => h('span', { class: 'small' }, k8sRes(x)) },
        { label: 'Evidence (observed)', tip: K.TIPS.observed, render: (x) => h('span', { class: 'small', title: x.evidence }, short(x.evidence, 90)) },
        { label: 'First seen', sort: 'first', render: (x) => ftime(x.first_seen) },
        { label: 'Last observed', sort: 'seen', render: (x) => h('span', { title: ftimeFull(x.last_seen) }, ftime(x.last_seen), x.not_seen_recently ? h('span', { class: 'badge b-medium', title: 'The collector has reported since, but not this finding: it may have been fixed or the resource removed.' }, 'not seen recently') : null) }],
      d.rows, { onRow: (x) => k8sFindingDrawer(x, f), ...sorter('severity', 'asc') }), pg(d), h('p', { class: 'small muted' }, d.note));
    }, 'No findings.');
  } else if (tab === 'rbac') {
    bar.append(k8sSel('Binding type', 'kind', f, [['', 'All bindings'], ['ClusterRoleBinding', 'ClusterRoleBinding (cluster-wide)'], ['RoleBinding', 'RoleBinding (one namespace)']]), k8sSel('Permission', 'flag', f, [['', 'Any'], ...Object.entries(K.RBAC_FLAGS)], K.TIPS.inferred));
    body.append(bar, panel('k8.rbac', 'RBAC and configuration', box));
    section(box, async () => { const c = await ctx(af || !!f.q); return { c, d: await api('/k8s/rbac' + qs(common2())) }; }, ({ c, d }) => {
      const lead = [staleNote(), h('p', { class: 'small muted' }, d.note), d.capped ? h('div', { class: 'notice' }, 'The binding list was capped; narrow it with a cluster or namespace.') : null, d.unreadable ? h('div', { class: 'notice' }, `${d.unreadable} binding record(s) could not be read (older records cut mid-JSON) and are left out.`) : null];
      if (!d.rows.length) return h('div', {}, lead, emptyBox(c, 'rbac'));
      return h('div', {}, lead, table([
        { label: 'Worst', render: (x) => (x.worst ? k8sSev(x.worst) : h('span', { class: 'muted' }, 'none inferred')) },
        { label: 'Binding', render: (x) => h('span', {}, h('b', {}, x.name), h('div', { class: 'muted small' }, x.kind, x.namespace ? ' · ' + x.namespace : ' · whole cluster', ' ', demoTag(x))) },
        { label: 'Role', render: (x) => x.observed.role_ref }, { label: 'Cluster', render: (x) => x.cluster },
        { label: 'Subjects (observed)', tip: K.TIPS.observed, render: (x) => h('span', { class: 'small' }, x.observed.subjects.slice(0, 3).map((s) => `${s.kind} ${s.name}`).join(', '), x.observed.subjects.length > 3 ? ` +${x.observed.subjects.length - 3} more` : '') },
        { label: 'Implied access (inferred)', tip: K.TIPS.inferred, render: (x) => h('span', { class: 'row' }, x.inferred.map((i) => h('span', { class: 'badge b-' + i.severity, title: i.why }, i.label)), x.inferred.length ? null : h('span', { class: 'dim' }, x.observed.rules_resolved ? 'nothing broad' : 'rules not resolved')) },
        { label: 'Last observed', render: (x) => ftime(x.last_seen) }], d.rows, { onRow: (x) => k8sRbacDrawer(x) }),
      pager(d.total, d.limit, d.offset, (o) => setF({ offset: String(o) }), (n) => setF({ limit: String(n), offset: '' })),
      d.service_accounts.length ? h('div', {}, h('h4', {}, 'Service accounts that hold a binding (observed)'), table([{ label: 'Service account', tip: K.TIPS.serviceAccount, render: (s) => `${s.namespace}/${s.name}` }, { label: 'Worst implied', render: (s) => (s.worst ? k8sSev(s.worst) : '—') }, { label: 'Bindings', render: (s) => s.bindings.join(', ') }], d.service_accounts.slice(0, 25))) : null);
    }, 'No bindings.');
  } else if (tab === 'audit') {
    bar.append(k8sSel('Verb', 'verb', f, [['', 'Any verb'], ...K.VERBS.map((v) => [v, v])], K.TIPS.verb), k8sSel('Outcome', 'outcome', f, [['', 'Any outcome'], ...Object.entries(K.OUTCOMES)], K.TIPS.outcome), k8sTxt('Resource', 'resource', f, 'pods/exec', 110), k8sTxt('Actor', 'user', f, 'user name', 130),
      k8sSel('Detection severity', 'severity', f, [['', 'Any'], ['critical,high', 'Critical or high'], ...K.SEVERITIES.map((s) => [s, s])]));
    body.append(bar, panel('k8.audit', 'Audit events', box));
    section(box, async () => { const c = await ctx(af); return { c, d: await api('/k8s/audit' + qs(common2())) }; }, ({ c, d }) => {
      const lead = h('div', { class: 'small muted' }, h('b', {}, 'Time range: '), `${ftime(d.range.from)} to ${ftime(d.range.to)}. `, d.oldest_stored ? `Oldest stored audit event: ${ftime(d.oldest_stored)}. ` : 'No audit event is stored. ', d.retention_note);
      if (!d.rows.length) return h('div', {}, lead, emptyBox({ ...c, nothingCollected: c.nothingCollected || !d.any_audit_events }, 'audit'));
      return h('div', {}, lead, staleNote(), table([
        { label: 'Time', sort: 'ts', render: (x) => h('span', { title: ftimeFull(x.ts) }, ftime(x.ts)) },
        { label: 'Actor', tip: 'The user or service account that made the request.', render: (x) => x.user || h('span', { class: 'dim' }, 'not recorded') },
        { label: 'Verb', tip: K.TIPS.verb, render: (x) => h('span', { class: 'mono' }, x.verb || '—') },
        { label: 'Resource', render: (x) => h('span', { class: 'small' }, x.resource || '—', x.obj_name ? h('div', { class: 'muted' }, x.obj_name) : null) },
        { label: 'Namespace', render: (x) => x.obj_ns || h('span', { class: 'dim' }, '—') },
        { label: 'Outcome', tip: K.TIPS.outcome, render: (x) => h('span', { class: 'badge ' + ({ success: 'b-ok', denied: 'b-high', failed: 'b-medium', unknown: 'b-muted' }[x.outcome]) }, (K.OUTCOMES[x.outcome] || x.outcome).split(' (')[0], x.code ? ' ' + x.code : '') },
        { label: 'Source', render: (x) => x.src_ip || h('span', { class: 'dim' }, '—') },
        { label: 'Detection', sort: 'severity', render: (x) => (x.rule_id ? h('span', {}, levelBadge(x.severity), ' ', h('span', { class: 'small' }, x.rule_description)) : h('span', { class: 'dim' }, 'no rule matched')) }],
      d.rows, { onRow: (x) => k8sAuditDrawer(x.event_id), ...sorter('ts', 'desc') }), pg(d), h('p', { class: 'small muted' }, d.note));
    }, 'No audit events.');
  } else {
    bar.append(k8sSel('Tag', 'tag', f, [['', 'Any'], ['mutable', 'Mutable tag (latest or none)'], ['pinned', 'Pinned by digest']], K.TIPS.digest));
    body.append(bar, panel('k8.images', 'Images', box));
    section(box, async () => { const c = await ctx(af || !!f.q); return { c, d: await api('/k8s/images' + qs(common2())) }; }, ({ c, d }) => {
      if (!d.rows.length) return emptyBox(c, 'images');
      return h('div', {}, staleNote(), table([
        { label: 'Repository', sort: 'image', render: (x) => h('span', { class: 'mono', title: x.ref }, K.shortRepo(x), x.mutable ? h('span', { class: 'badge b-medium', title: 'A tag that can move: the content can change without a manifest change.' }, 'mutable tag') : null) },
        { label: 'Tag', render: (x) => x.tag || h('span', { class: 'dim' }, 'none') },
        { label: 'Digest', tip: K.TIPS.digest, render: (x) => (x.digest ? h('span', { class: 'mono', title: x.digest }, K.shortDigest(x.digest)) : h('span', { class: 'muted small' }, 'not in the reference')) },
        { label: 'Used by', sort: 'workloads', render: (x) => h('span', {}, h('a', { href: href('kubernetes', { tab: 'workloads', image: x.ref, cluster: f.cluster }) }, `${x.workloads} workload${x.workloads === 1 ? '' : 's'}`), h('div', { class: 'muted small' }, x.used_by.slice(0, 2).map((u) => u.split('/').slice(1).join('/')).join(', '), x.workloads > 2 ? '…' : '')) },
        { label: 'Scan', sort: 'findings', render: (x) => (x.scan.findings ? h('a', { href: href('vulnerabilities', { scope: 'image', image: x.ref }) }, K.scanText(x.scan)) : h('span', { class: 'muted small' }, K.scanText(x.scan))) },
        { label: 'Provenance', render: () => h('span', { class: 'muted small', title: 'Signatures, SBOMs and attestations are not collected.' }, 'not collected') }], d.rows, { ...sorter('workloads', 'desc') }),
      pg(d), h('p', { class: 'small muted' }, d.note));
    }, 'No images.');
  }
  return out;
}
function k8sWorkloadDrawer(w, f) {
  drawer(`${w.kind} ${w.name}`, async (b) => {
    const d = await api('/k8s/workload' + qs({ cluster: w.cluster, namespace: w.namespace, kind: w.kind, name: w.name })); const r = d.resource; const det = d.detail;
    const yn = (v) => (v === null || v === undefined ? h('span', { class: 'muted' }, 'not set') : String(v));
    put(b, h('div', { class: 'row' }, r.flags.map((x) => h('span', { class: 'badge b-' + x.severity }, x.label)), r.flags.length ? null : h('span', { class: 'muted small' }, 'No security flags in the collected settings'), demoTag(r)),
      r.stale ? h('div', { class: 'notice' }, 'This workload was not seen in the latest collection: it may have been deleted, or the collector may be failing.') : null,
      h('h4', {}, 'Observed'), kv({ Cluster: r.cluster, Namespace: r.namespace || '(cluster scope)', Kind: r.kind, Name: r.name, UID: r.uid, 'Service account': r.service_account || '', Node: r.node || (r.kind === 'Pod' ? '' : 'not applicable to a controller'),
        'Desired replicas': r.kind === 'Pod' ? '' : String(r.replicas), 'Ready replicas': det && det.ready_replicas !== null ? String(det.ready_replicas) : '', Phase: det && det.phase ? det.phase : '', 'Last observed': ftimeFull(r.ts) }),
      h('h4', {}, 'Labels'), Object.keys(r.labels || {}).length ? h('div', {}, Object.entries(r.labels).slice(0, 40).map(([k, v]) => h('span', { class: 'tag', title: `${k}=${v}` }, `${k}=${short(v, 40)}`))) : h('div', { class: 'muted small' }, 'No labels.'),
      h('h4', {}, 'Annotations'), det ? (det.annotations && Object.keys(det.annotations).length ? kv(det.annotations) : h('div', { class: 'muted small' }, 'No annotations collected (a key that looks like it holds a credential keeps its key but not its value).')) : h('div', { class: 'muted small' }, 'Not available: ' + d.detail_note),
      h('h4', {}, 'Containers'), det ? h('div', {}, d.detail_note ? h('div', { class: 'notice' }, d.detail_note) : null, table([
        { label: 'Container', render: (c) => h('span', {}, h('b', {}, c.name), c.init ? h('span', { class: 'tag' }, 'init') : null) },
        { label: 'Image', render: (c) => h('span', {}, h('span', { class: 'mono', title: c.image }, K.imageLine(c.image_parts)), h('div', { class: 'muted small' }, c.image_parts.digest ? 'pinned: ' + K.shortDigest(c.image_parts.digest) : (c.image_id && K.digestOf(c.image_id) ? 'pulled: ' + K.shortDigest(K.digestOf(c.image_id)) : 'digest not reported'), c.image_parts.mutable ? ' · mutable tag' : '')) },
        { label: 'Security context', tip: 'As declared in the spec. "not set" means the spec says nothing, which is different from false.', render: (c) => h('span', { class: 'small' }, `privileged ${c.privileged ? 'yes' : 'no'} · runAsNonRoot `, yn(c.run_as_non_root), ' · runAsUser ', yn(c.run_as_user), ' · allowPrivilegeEscalation ', yn(c.allow_privilege_escalation), ' · readOnlyRootFS ', yn(c.read_only_root_fs),
          c.capabilities_add.length ? ' · caps added: ' + c.capabilities_add.join(',') : '', c.capabilities_drop.length ? ' · dropped: ' + c.capabilities_drop.join(',') : '', c.has_limits ? '' : ' · no limits') }], det.containers),
      det.pod_security_context ? h('div', { class: 'small muted' }, 'Pod security context: runAsNonRoot ', yn(det.pod_security_context.run_as_non_root), ', runAsUser ', yn(det.pod_security_context.run_as_user), ', seccomp ', det.pod_security_context.seccomp_profile || 'not set') : null)
        : h('div', { class: 'notice' }, 'Container detail is not available. ', d.detail_note, ' Image references from the inventory: ', k8sImg(r.image_refs, 10)),
      h('h4', {}, `Related findings (${d.risks.length})`), d.risks.length ? h('ul', { class: 'plain' }, d.risks.map((x) => h('li', {}, k8sSev(x.severity), ' ', h('button', { class: 'lnk', onclick: () => k8sFindingDrawer(x, f) }, x.title), ' ', h('span', { class: 'muted small' }, 'last observed ' + ftime(x.last_seen))))) : h('div', { class: 'muted small' }, 'No findings recorded for this workload. That is only what the collected checks cover.'),
      h('h4', {}, 'Recent audit events (7 days)'), d.audit.length ? h('ul', { class: 'plain' }, d.audit.map((a) => h('li', {}, h('span', { class: 'muted small' }, ftime(a.ts)), ' ', h('button', { class: 'lnk', onclick: () => k8sAuditDrawer(a.event_id) }, `${a.verb || '?'} by ${a.user || 'unknown'}`), ' ', h('span', { class: 'badge b-muted' }, a.outcome)))) : h('div', { class: 'muted small' }, 'No audit events for this object. If the audit webhook is not configured, none would be received.'),
      h('div', { class: 'row' }, h('a', { class: 'btn', href: href('kubernetes', { tab: 'risks', cluster: r.cluster, namespace: r.namespace, name: r.name }), onclick: () => closeDrawer() }, 'All findings for this name'), h('a', { class: 'btn', href: href('kubernetes', { tab: 'audit', cluster: r.cluster, namespace: r.namespace, q: r.name }), onclick: () => closeDrawer() }, 'Audit events in this namespace')),
      h('details', {}, h('summary', {}, 'Not collected for any workload'), h('ul', { class: 'plain small' }, d.not_collected.map((x) => h('li', {}, x)))));
  });
}
function k8sFindingDrawer(x, f) {
  drawer(x.title, async (b) => {
    const e = x.explain || {};
    put(b, h('div', { class: 'row' }, k8sSev(x.severity), h('span', { class: 'mono' }, x.check_id), demoTag(x)),
      h('h4', {}, 'Observed'), kv({ 'Affected resource': k8sRes(x), Evidence: x.evidence, 'First seen': ftimeFull(x.first_seen), 'Last observed': ftimeFull(x.last_seen), Reference: x.reference }),
      x.not_seen_recently ? h('div', { class: 'notice' }, 'The collector has reported on this cluster since, but not this finding: it may have been fixed or the resource removed.') : null,
      h('h4', {}, 'Why it matters'), h('p', {}, e.why || 'No explanation is catalogued for this check.'), h('div', { class: 'small muted' }, 'A general explanation of the setting. It does not say that anything bad happened in this cluster.'),
      e.inspect && e.inspect.length ? h('div', {}, h('h4', {}, 'What to inspect next'), h('ul', { class: 'plain' }, e.inspect.map((t) => h('li', {}, t)))) : null,
      h('h4', {}, 'Recommendation (text only)'), h('p', {}, x.remediation || e.recommendation || ''), e.recommendation && x.remediation && e.recommendation !== x.remediation ? h('p', { class: 'muted' }, e.recommendation) : null,
      h('div', { class: 'small muted' }, 'This page cannot change a cluster. Make any change through your own change process.'),
      h('div', { class: 'row' }, !x.rbac && K.KINDS.includes(x.resource_kind) ? h('button', { onclick: () => { closeDrawer(); k8sWorkloadDrawer({ cluster: x.cluster, namespace: x.namespace, kind: x.resource_kind, name: x.resource_name }, f); } }, 'Open the workload') : null,
        x.rbac ? h('a', { class: 'btn', href: href('kubernetes', { tab: 'rbac', cluster: x.cluster, namespace: x.namespace, q: x.resource_name }), onclick: () => closeDrawer() }, 'Open in RBAC') : null,
        h('a', { class: 'btn', href: href('kubernetes', { tab: 'audit', cluster: x.cluster, namespace: x.namespace }), onclick: () => closeDrawer() }, 'Audit events in this namespace')));
  });
}
function k8sRbacDrawer(x) {
  drawer(`${x.kind} ${x.name}`, async (b) => {
    const o = x.observed;
    put(b, h('div', { class: 'row' }, x.worst ? k8sSev(x.worst) : h('span', { class: 'muted' }, 'nothing broad inferred'), demoTag(x)),
      h('h4', {}, 'Observed (read from the cluster)'), kv({ Cluster: x.cluster, Kind: x.kind, Scope: x.scope === 'cluster' ? 'whole cluster' : 'namespace ' + x.namespace, Role: o.role_ref, 'Last observed': ftimeFull(x.last_seen) }),
      h('h5', {}, `Subjects (${o.subjects.length})`), o.subjects.length ? table([{ label: 'Kind', render: (s) => s.kind }, { label: 'Name', render: (s) => s.name }, { label: 'Namespace', render: (s) => s.namespace || '—' }], o.subjects) : h('div', { class: 'muted small' }, 'No subjects.'),
      h('h5', {}, `Rules of ${o.role_ref} (${o.rules.length}, at most 50 collected)`), o.rules.length ? table([{ label: 'Verbs', render: (r) => (r.verbs || []).join(', ') }, { label: 'Resources', render: (r) => (r.resources || []).join(', ') }, { label: 'API groups', render: (r) => (r.apiGroups || []).map((g) => g || 'core').join(', ') }], o.rules)
        : h('div', { class: 'muted small' }, 'The role’s rules were not resolved (the role was not found, or is an aggregated ClusterRole). Implied access cannot be judged from rules.'),
      o.truncated.length ? h('div', { class: 'notice' }, 'Some detail was dropped to fit the record: ' + o.truncated.join(', ') + '.') : null,
      h('h4', {}, 'Inferred (what the observed facts imply)'), h('div', { class: 'small muted' }, K.TIPS.inferred), x.inferred.length ? h('ul', { class: 'plain' }, x.inferred.map((i) => h('li', {}, h('span', { class: 'badge b-' + i.severity }, K.sevText(i.severity)), ' ', h('b', {}, i.label), ': ', i.why))) : h('div', { class: 'muted small' }, 'Nothing broad or sensitive was inferred from the collected rules.'),
      h('h4', {}, 'Detected by the collector’s checks'), x.detected.length ? h('ul', { class: 'plain' }, x.detected.map((d) => h('li', {}, k8sSev(d.severity), ' ', d.title, h('div', { class: 'small muted' }, d.evidence)))) : h('div', { class: 'muted small' }, 'No check matched this binding.'),
      h('div', { class: 'row' }, h('a', { class: 'btn', href: href('kubernetes', { tab: 'risks', kind: 'rbac', cluster: x.cluster, name: x.name }), onclick: () => closeDrawer() }, 'Findings for this binding')));
  });
}
function k8sAuditDrawer(id) {
  fullPageFor('#/open?panel=k8s-audit&id=' + encodeURIComponent(id));
  drawer('Kubernetes audit event', async (b) => {
    const d = await api('/k8s/audit/' + encodeURIComponent(id)); const e = d.event, r = d.request;
    put(b, h('div', { class: 'row' }, e.rule_id ? levelBadge(e.severity) : h('span', { class: 'muted' }, 'no rule matched'), h('span', { class: 'badge b-muted' }, K.OUTCOMES[e.outcome] || e.outcome), demoTag(e)), e.rule_description ? h('p', {}, e.rule_description) : null,
      d.parsed ? null : h('div', { class: 'notice' }, 'The stored record could not be parsed; only its summary is shown.'),
      kv({ Time: ftimeFull(e.ts), Cluster: e.cluster, Actor: e.user, 'Actor groups': r.user_groups.join(', '), Verb: r.verb, Resource: r.subresource ? `${r.resource}/${r.subresource}` : r.resource, Namespace: r.namespace, Name: r.name, 'Response code': r.response_code === null ? '' : String(r.response_code),
        'Audit stage': r.stage, 'Source IP': e.src_ip, 'User agent': r.user_agent, 'Request URI': r.request_uri, 'MITRE ATT&CK': (e.mitre_ids || []).join(', '), 'Record id': e.event_id }),
      h('div', { class: 'small muted' }, d.note), h('div', { class: 'row' }, h('button', { onclick: () => { closeDrawer(); eventDrawer(id); } }, 'Open the raw event')));
  });
}

// ------------------------------------------------------------------ AI Analysis page: worker + model health, queue and every analysis (NDR "Model Health" + incident AI panel)
// ------------------------------------------------------------------ AI detections (shadow mode): findings from the AI anomaly-detection stage, reviewed by analysts
// Separate from alerts on purpose (docs/ai-detection.md): never counted in KPIs or the alert queue, and nothing in the platform acts on a finding.
const RISK_CLS = { low: 'b-low', medium: 'b-medium', high: 'b-high', critical: 'b-critical' };
const REVIEW_BADGE = { '': ['b-muted', 'To review'], true_positive: ['b-critical', 'True positive'], false_positive: ['b-ok', 'False positive'], needs_info: ['b-medium', 'Needs info'] };
const DET_WARN = { unsupported_claim: 'States an attack succeeded or failed without evidence', intel_claim: 'Calls an address "known malicious" from a feed match', remediation_text: 'Contains a command or action instruction (never executed)',
  ungrounded_address: 'Names addresses that are not in the evidence', ungrounded_host_name: 'Names hosts that are not in the evidence', ungrounded_numbers: 'Cites numbers that are not in the evidence', verdict_downgraded: 'Verdict lowered because no finding had valid citations' };
const MIN_REVIEWED = 30; // display rule of thumb only: below this the percentage is hidden because the interval is too wide to mean anything
const pct = (x) => (x === null || x === undefined ? 'n/a' : Math.round(x * 100) + '%');
function detectionDrawer(id, done) {
  fullPageFor('#/open?panel=ai-detection&id=' + encodeURIComponent(id));
  drawer('AI finding (shadow mode)', async (body) => {
    const d = await api('/ai/detections/' + encodeURIComponent(id)); const f = d.finding, r = f.result || {}, fi = r.finding || {}, v = f.validation || {}, st = ((f.evidence || {}).statistics) || {}, bl = st.baseline || {};
    const note = h('input', { placeholder: 'Why? (required for a false positive)', 'aria-label': 'Review note' });
    const rev = (verdict, label, cls) => h('button', { class: cls || '', onclick: async () => { try { await api(`/ai/detections/${encodeURIComponent(id)}/review`, { method: 'POST', body: { verdict, note: note.value } }); toast('Review recorded'); closeDrawer(); if (done) done(); } catch (x) { toast(x.message); } } }, label);
    const refOf = Object.fromEntries(Object.entries(f.refs || {}).filter(([, x]) => x.type === 'event').map(([k, x]) => [x.id, k]));
    let showEv = false; const evBox = h('div', {});
    put(body,
      h('div', { class: 'notice' }, d.label),
      h('div', { class: 'row' }, h('span', { class: 'badge ' + (RISK_CLS[f.risk_band] || '') }, `${f.risk_band} · ${f.risk_score}/100`), h('b', {}, f.title), demoTag(f)),
      kv({ Host: ent('host', f.asset_id, f.hostname || f.asset_id), Window: `${ftime(f.window_start)} to ${ftime(f.window_end)}`, Category: (f.category || '').replace(/_/g, ' '), 'Model confidence': `${f.confidence} (capped when checks raise warnings)`,
        'Risk score': `${f.risk_score}/100: a heuristic that orders the review queue. It is not a probability.`, 'Statistical anomaly': `${f.anomaly_score} of 1 compared with this host's own history`,
        'MITRE ATT&CK': (f.mitre_ids || []).map((t) => h('a', { href: `https://attack.mitre.org/techniques/${t.replace('.', '/')}/`, target: '_blank', rel: 'noopener noreferrer' }, t + ' ')),
        Review: f.review ? `${(REVIEW_BADGE[f.review] || [0, f.review])[1]} by ${f.reviewed_by} at ${ftime(f.reviewed_ts)}${f.review_note ? ': ' + f.review_note : ''}` : 'Not reviewed yet' }),
      (v.warnings || []).length ? h('div', { class: 'callout warn', role: 'alert' }, h('b', {}, 'Check this finding. '), v.warnings.map((w) => { const k = w.split(':')[0]; return h('div', {}, h('b', {}, (DET_WARN[k] || k.replace(/_/g, ' ')) + '. '), h('span', { class: 'muted small' }, w.slice(k.length + 1).trim())); })) : null,
      h('div', { class: 'callout' }, AID.HYPOTHESIS_NOTE), h('h4', {}, 'Why the AI flagged it (a hypothesis)'), h('p', {}, fi.explanation || ''), r.summary ? h('p', { class: 'muted' }, h('b', {}, 'Summary: '), r.summary) : null,
      r.uncertainty ? h('p', { class: 'muted' }, h('b', {}, 'What the AI could not tell: '), r.uncertainty) : null,
      aiList('Benign explanations to consider', fi.benign_explanations), aiList('What would confirm or refute it (things an analyst could look at)', fi.what_would_confirm), aiList('Telemetry the AI says is missing', fi.missing_telemetry),
      h('h4', {}, 'Statistics against this host\'s own history'),
      kv({ 'Events in the window': num(st.window_events), 'Events per hour in the window': st.events_per_hour_in_window, 'Normal events per hour (mean, std)': `${bl.events_per_hour_mean} , ${bl.events_per_hour_std}`,
        'History available': `${bl.days} days, ${bl.hours_with_data} hours with data, ${num(bl.events)} events`, 'History too short to judge (cold start)': st.cold_start ? 'yes: scores are reduced and findings capped' : 'no' }),
      st.components ? table([{ label: 'Signal', key: 'k' }, { label: 'Strength (0 to 1)', render: (x) => x.v.toFixed(2) }], Object.entries(st.components).map(([k, v_]) => ({ k, v: v_ }))) : null,
      h('h4', {}, `Cited evidence (${d.events.length} events)`), d.events.length ? table([{ label: 'Ref', render: (x) => refOf[x.event_id] || '' }, { label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Log message', cls: 'wide', render: msgLink }, { label: 'User', key: 'user' }, { label: 'Source', render: (x) => (x.src_ip ? ent('ip', x.src_ip) : '') }], d.events, { onRow: (x) => eventDrawer(x.event_id) }) : h('div', { class: 'muted' }, 'The cited events are no longer stored (aged out).'),
      h('h4', {}, 'Rule-based alerts on this host in the same window'),
      d.rule_alerts.length ? table([{ label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Level', render: (x) => levelBadge(Number(x.level)) }, { label: 'Description', key: 'description' }], d.rule_alerts, { onRow: (x) => alertDrawer(x.alert_id) })
        : h('div', { class: 'muted' }, 'None. The fixed rules raised no alert here, so this finding is something only the AI stage surfaced; weigh it accordingly.'),
      h('div', { class: 'muted small mono' }, `finding ${f.finding_id} · model ${f.model} · prompt ${f.prompt_version} · schema ${f.schema_version} · ${num(f.duration_ms)} ms · evidence ${String(f.evidence_hash).slice(0, 12)}`),
      (f.sanitization && (f.sanitization.injection_flagged || f.sanitization.redactions)) ? h('div', { class: 'muted small' }, `Before analysis: ${f.sanitization.redactions || 0} secret(s) redacted, ${f.sanitization.injection_flagged || 0} string(s) that looked like instructions removed.`) : null,
      h('div', { class: 'row' }, h('button', { onclick: (e) => { showEv = !showEv; e.target.textContent = (showEv ? 'Hide' : 'Show') + ' the evidence sent to the model'; evBox.replaceChildren(showEv ? pre(f.evidence) : ''); } }, 'Show the evidence sent to the model')), evBox,
      can('feedback') ? h('div', {}, h('h4', {}, 'Your verdict'), h('div', { class: 'row' }, note, rev('true_positive', 'True positive', 'primary'), rev('false_positive', 'False positive'), rev('needs_info', 'Needs more information')),
        h('div', { class: 'muted small' }, 'Verdicts only measure the detector. They do not change any alert, and no action is taken on the host.')) : null);
  });
}
const DET_UI = { setF, openFinding: (id, done) => detectionDrawer(id, done), riskClass: (b) => RISK_CLS[b] || '', reviewBadge: (v) => REVIEW_BADGE[v] || ['b-muted', v], refresh: () => render() };
function aiDetections(f) { return aiDetectionsPage(f, DET_UI); }      // status, coverage, host states, scan windows, quality and findings: public/aidetectpage.js
function aiScopePanel(f, covP) {
  const body = h('div', {});
  section(body, () => covP().then((c) => ({ c })), ({ c }) => {
    const sc = AI.scopeInfo(null, c); const li = (a) => h('ul', { class: 'plain small' }, a.map((x) => h('li', {}, x)));
    return h('div', {},
      h('p', {}, h('b', {}, 'What this page is for. '), 'It shows the advisory reports a local model wrote about groups of alerts the fixed rules had already raised, next to the data each report was built from. It does not detect anything and it does not act.'),
      h('div', { class: 'grid g2' }, h('div', {}, h('div', { class: 'sec-label' }, 'What is analysed'), li(sc.analyses), h('p', { class: 'small muted' }, sc.automatic)),
        h('div', {}, h('div', { class: 'sec-label' }, 'What is not analysed here'), li(sc.notAnalysed))),
      h('details', {}, h('summary', {}, 'What the model is given'), li(sc.sees), h('p', { class: 'small muted' }, sc.sanitised)),
      h('p', { class: 'small muted' }, sc.advisory));
  }, 'Scope not available.');
  return panel('ai.scope', 'What this analyses', body);
}
function aiCoveragePanel(f, covP, rerender) {
  const body = h('div', {});
  section(body, () => covP(true), (c) => {
    const cl = { analysed: 'b-ok', stale: 'b-medium', queued: 'b-medium', failed: 'b-critical', none: 'b-muted' };
    const k = c.counts; const att = c.needs_attention || [];
    return h('div', {}, h('p', {}, AI.coverageSummary(c)),
      c.groups ? h('div', { class: 'row' }, [['analysed', k.analysed], ['stale', k.stale], ['queued', k.queued], ['failed', k.failed], ['none', k.none]].map(([id, n]) => h('span', { class: 'badge ' + cl[id], title: AI.COVERAGE[id] }, `${AI.COVERAGE[id]}: ${num(n)}`))) : null,
      att.length ? table([{ label: 'State', render: (x) => h('span', { class: 'badge ' + cl[x.state], title: x.error_info ? x.error_info.text : '' }, AI.COVERAGE[x.state]) }, { label: 'Level', render: (x) => levelBadge(x.level) },
        { label: 'Alert group', render: (x) => h('div', {}, h('div', {}, x.description, ' ', demoTag({ synthetic: x.synthetic })), h('div', { class: 'muted small' }, ent('host', x.asset_id, x.hostname || x.asset_id), ' · ', ent('rule', x.rule_id), ` · ${num(x.alert_count)} alerts · newest ${ftime(x.last_alert_ts)}`)) },
        { label: 'Analysed', render: (x) => (x.analysed_at ? ftime(x.analysed_at) : h('span', { class: 'dim' }, 'never')) },
        { label: '', render: (x) => h('span', { class: 'row' }, h('button', { onclick: (e) => { e.stopPropagation(); alertDrawer(x.anchor_alert_id); } }, 'Open alert'), can('ai') && c.enabled ? h('button', { onclick: async (e) => { e.stopPropagation(); e.target.disabled = true; try { const r = await api('/ai/reanalyze', { method: 'POST', body: { alert_id: x.anchor_alert_id } }); toast(r.queued ? 'Queued for analysis' : (r.note || 'Not queued')); rerender(); } catch (er) { toast(er.message); e.target.disabled = false; } } }, x.state === 'stale' ? 'Re-analyse' : 'Analyse') : null) }], att) : null,
      c.capped ? h('div', { class: 'small muted' }, 'More than 300 alert groups match; the most severe are counted.') : null, h('p', { class: 'small muted' }, c.note));
  }, 'No coverage data.');
  return panel('ai.coverage', 'Coverage: which alert groups have an analysis', body);
}
const AI_TABS = [['analyses', 'Alert analyses'], ['detections', 'AI detections']]; const AI_TAB_IDS = AI_TABS.map((t) => t[0]);
function aiPage(f) {
  if (f.alert && !f.tab) return panelPage({ panel: 'ai-group', id: f.alert });          // an alert group's analysis is a full page of its own (the drawer remains a preview)
  const out = h('div', {}); const f2 = { ...f, range: f.range || '7d' };
  out.append(head('AI analysis', 'Advisory reports from a local model (Ollama) about groups of alerts the rules already raised, with the data each one was built from. It cannot change severity, status or notifications and cannot trigger any action.'));
  const tab = AI_TAB_IDS.includes(f.tab) ? f.tab : 'analyses';
  out.append(tabsBar({ ...f, tab }, AI_TABS));
  if (tab === 'detections') return (out.append(aiDetections(f)), out);
  const sel = (label, key, opts) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => setF({ [key]: e.target.value, offset: '' }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[key] || '') === v }, l))));
  out.append(toolbar(f2, { noAsset: true, searchHint: 'host, rule or description', extra: [sel('Status', 'status', AI.STATUSES), sel('Risk', 'band', [['', 'Any risk'], ['critical,high', 'Critical or high'], ...AI.BANDS.map((b) => [b, b])]), sel('Checks', 'flag', AI.FLAG_OPTIONS)] }));
  // one coverage read feeds both the scope panel and the coverage panel
  let first = api('/ai/coverage' + qs({ demo: f.demo })); const covP = (again) => { if (first) { const p = first; first = null; return p; } return api('/ai/coverage' + qs({ demo: f.demo })); };
  const rt = h('div', {}), list = h('div', {});
  let rerender = () => render();
  out.append(aiScopePanel(f, () => covP()), aiCoveragePanel(f, () => covP(), () => rerender()), panel('ai.runtime', 'AI worker and model', rt), panel('ai.jobs', 'Analyses', list));
  section(rt, () => api('/ai/runtime'), (d) => {
    const o = d.ollama, r = d.runtime, q = d.queue, lim = d.limits;
    const note = (t, warn) => h('div', { class: 'notice', style: warn ? {} : { borderLeftColor: 'var(--accent)' } }, t);
    const secs = (ms) => (ms == null ? '—' : (ms / 1000).toFixed(1) + ' s');
    return h('div', {},
      !d.enabled ? note(d.reason || 'AI analysis is off.') : null,
      d.enabled && d.gateway_unreachable ? note('The AI gateway did not answer. Everything else is unaffected.', true) : null,
      d.enabled && !d.gateway_unreachable && d.worker_running === false ? note(d.reason || 'The analysis worker is not running; on-demand analysis may still work.', true) : null,
      d.enabled && o && !o.reachable ? note(`Ollama is not reachable${o.error ? ': ' + o.error : ''}. Analyses wait and are retried automatically.`, true) : null,
      d.enabled && o && o.reachable && o.model && !o.model.present ? note(`Ollama is reachable but model "${d.configured_model}" is not installed. Nothing is pulled automatically (run scripts/pull-model.sh). Installed: ${(o.models_available || []).join(', ') || 'none'}.`, true) : null,
      h('div', { class: 'stats' },
        stat('Active model', d.configured_model || '—', { sub: !o ? 'not checked yet' : (o.model && o.model.present ? `${o.model.parameter_size || ''} ${o.model.quantization || ''} ${o.model.digest ? o.model.digest.slice(0, 12) : ''}`.trim() || 'installed' : 'not installed'), tone: 'info' }),
        stat('Ollama', o ? (o.reachable ? 'Reachable' : 'Unreachable') : '—', { sub: o ? `circuit ${o.circuit} · ${o.in_flight} in flight` : '', tone: o && !o.reachable ? 'med' : 'ok' }),
        stat('Queue depth', q ? q.pending + q.running : '—', { sub: q ? `${q.running} running · oldest ${q.oldest_pending_age_sec ? Math.round(q.oldest_pending_age_sec / 60) + ' min' : '—'}` : '', tone: 'info' }),
        stat('Last successful analysis', r && r.last_success ? ago(new Date(r.last_success * 1000).toISOString().replace('T', ' ').replace('Z', '')) : 'Never', { sub: r && r.last_success ? ftime(new Date(r.last_success * 1000).toISOString()) : 'none yet', tone: 'info' }),
        stat('Inference latency', r ? secs(r.p50_ms) : '—', { sub: r ? `median · p95 ${secs(r.p95_ms)}` : '', tone: 'info' }),
        stat('Errors (24 h)', q ? q.failed_24h : '—', { sub: r ? `${r.validation_failures} invalid replies · ${r.injection_flagged} injection strings removed` : '', tone: q && q.failed_24h ? 'med' : 'ok' })),
      d.detect ? h('div', { class: 'muted small' }, `AI detection (shadow mode): ${d.detect.enabled ? 'on' : 'off'} · ${num(d.detect.ticks)} scans · ${num(d.detect.model_calls)} model calls · ${num(d.detect.findings)} findings · ${num(d.detect.below_threshold)} windows below threshold`) : null,
      d.versions ? h('div', { class: 'muted small mono' }, `prompt ${d.versions.prompt} · schema ${d.versions.schema}${lim ? ` · auto-analysis ${lim.auto ? 'on' : 'off'} for level ≥ ${lim.min_level} (${lim.scan_batch} groups per scan) · timeout ${lim.timeout_s} s · concurrency ${lim.max_concurrent} · queue limit ${lim.max_queue} · re-analyse after ${Math.round(lim.reanalyze_sec / 3600)} h` : ''}`) : null,
      h('div', { class: 'muted small' }, d.note || 'Ollama is optional. When it is unavailable, detection, correlation and alerting continue unchanged.'));
  });
  const q = AI.jobsQuery(f2); const af = AI.activeFilters(f2).length > 0;
  section(list, () => api('/ai/jobs' + qs(q)), (d) => {
    if (!d.rows.length) return h('div', { class: 'state', role: 'status' }, h('div', {}, af ? 'No analyses match these filters.' : 'No analyses in this time range.'),
      h('div', { class: 'muted' }, af ? 'Remove a filter or widen the time range.' : 'With automatic analysis on, the worker analyses the highest-severity alert groups; analysts can also queue one from an alert or from the coverage panel. An empty list does not mean the alerts were reviewed.'),
      af ? h('button', { class: 'lnk', onclick: () => setF({ status: '', band: '', flag: '', q: '' }) }, 'Clear the filters') : null);
    return h('div', {}, table([
      { label: 'When', sort: 'created', render: (x) => h('span', { class: 'nowrap' }, ftime(x.created_ts)) }, { label: 'Level', sort: 'level', render: (x) => levelBadge(Number(x.level)) },
      { label: 'Alert group', render: (x) => h('div', {}, h('div', {}, x.description, ' ', demoTag({ synthetic: Number(x.synthetic) })), h('div', { class: 'muted small' }, ent('host', x.asset_id, x.hostname || x.asset_id), ' · ', ent('rule', x.rule_id), ` · ${num(x.alert_count)} alerts`)) },
      { label: 'Status', render: (x) => { const [c, l, why] = AI.stateInfo(x.status); return h('span', { class: 'badge ' + c, title: x.error_info ? x.error_info.text : why }, l, x.error_info ? ' · ' + x.error_info.kind.replace(/_/g, ' ') : ''); } },
      { label: 'Model view', tip: 'The model’s reading of the activity. It does not change the detection.', render: (x) => (x.assessment ? AI_ASSESS[x.assessment] || x.assessment : '—') }, { label: 'Confidence', tip: 'A label from the model, not a probability.', render: (x) => x.confidence || '—' },
      { label: 'Outcome (model)', tip: 'The model’s outcome view. The data-based outcome is shown in the analysis.', render: (x) => (x.outcome ? AI_OUTCOME[x.outcome] || x.outcome : '—') },
      { label: 'Checks', render: (x) => h('span', {}, Number(x.warnings) ? h('span', { class: 'badge b-medium', title: 'Claim checks raised warnings' }, `${x.warnings} warning${Number(x.warnings) === 1 ? '' : 's'}`) : (x.status === 'completed' ? h('span', { class: 'badge b-ok', title: 'No claim-check warning. That does not make the report correct.' }, 'no warnings') : ''), Number(x.disagrees) ? h('span', { class: 'badge b-high', title: 'The model rated the activity lower than the detection' }, 'disagrees') : '') },
      { label: 'Model', render: (x) => (x.model ? h('span', { class: 'mono small' }, `${x.model} · ${num(x.duration_ms)} ms`) : '—') }, { label: 'Trigger', key: 'trigger' }],
    d.rows, { onRow: (x) => aiAnalysisDrawer(x), sort: { col: f.sort || 'created', dir: f.order || 'desc' }, onSort: (c) => setF({ sort: c, order: (f.sort || 'created') === c && (f.order || 'desc') === 'desc' ? 'asc' : 'desc', offset: '' }) }),
    pager(d.total, d.limit, d.offset, (o) => setF({ offset: String(o) }), (n) => setF({ limit: String(n), offset: '' })), h('p', { class: 'small muted' }, d.note));
  }, 'No analyses.');
  return out;
}

// ------------------------------------------------------------------ hosts (list + per-host investigation view)
const STATUS_BADGE = (st) => h('span', { class: 'badge ' + ({ online: 'b-ok', stale: 'b-medium', offline: 'b-critical' }[st] || 'b-muted') }, st);
function assets(f) {
  if (f.asset) return hostView(f);
  const out = h('div', {}); const c = { range: f.range, from: f.from, to: f.to, demo: f.demo, q: f.q, criticality: f.criticality, type: f.type };
  out.append(head('Hosts', 'Every asset reporting into the platform. Click a host for its alerts, file changes, open ports, vulnerabilities, software, processes and network activity.'), toolbar(f, { noAsset: true, searchHint: 'host name or id', extra: [h('label', {}, 'Type', h('select', { 'aria-label': 'Type', onchange: (e) => setF({ type: e.target.value }) }, [['', 'Any'], ['server', 'Server'], ['endpoint', 'Endpoint']].map(([v, l]) => h('option', { value: v, selected: (f.type || '') === v }, l)))), h('label', {}, 'Criticality', h('select', { 'aria-label': 'Criticality', onchange: (e) => setF({ criticality: e.target.value }) }, [['', 'Any'], ['unset', 'Not set'], ...O.CRITICALITY.slice(1).reverse()].map(([v, l]) => h('option', { value: v, selected: (f.criticality || '') === v }, l))))] }));
  const kp = h('div', {}), st = h('div', {}), os = h('div', {}), list = h('div', {});
  out.append(kp, h('div', { class: 'grid g2' }, panel('ho.status', 'Agent status', st), panel('ho.os', 'Operating systems', os)), panel('ho.list', 'Hosts', list));
  section(kp, () => api('/hosts' + qs(c)), (d) => {
    const R = { range: f.range, from: f.from, to: f.to, demo: f.demo };
    st.replaceChildren(donut(['online', 'stale', 'offline'].map((k) => ({ k, n: d.kpis[k] })), { colorFn: (i) => ({ online: 'var(--ok)', stale: 'var(--med)', offline: 'var(--crit)' }[i.k]), center: { value: num(d.kpis.hosts), label: 'hosts' } }) || empty('No hosts yet.'));
    os.replaceChildren(donut(d.os, { pie: true }) || empty('No OS data.'));
    const sort = (f.sort || 'risk'); const key = { alerts: 'alerts', critical: 'critical', fim: 'fim_changes', vulns: 'vulns', ports: (x) => x.ports.risky, host: 'hostname', seen: 'last_seen', type: 'type', endpoint: 'endpoint' }[sort];
    const rows = d.rows.slice(); if (key) rows.sort((a, b) => { const va = typeof key === 'function' ? key(a) : a[key], vb = typeof key === 'function' ? key(b) : b[key]; return (f.order === 'asc' ? 1 : -1) * (va > vb ? 1 : va < vb ? -1 : 0); });
    const S = (name, id) => ({ sort: id });
    // badges in one column start at the same place: every count in a column takes the width of its longest one (digits are all 1ch wide in tables)
    const alertsW = Math.max(1, ...rows.map((x) => num(x.alerts).length)), vulnsW = Math.max(1, ...rows.map((x) => num(x.vulns).length));
    const portDigits = (x) => String(x.ports.listeners).length + String(x.ports.exposed).length; const portsW = Math.max(0, ...rows.filter((x) => x.ports.listeners).map(portDigits));
    const count = (n, w) => h('span', { class: 'cnt-n', style: { minWidth: w + 'ch' } }, num(n));
    list.replaceChildren(rows.length ? h('div', {}, table([
      { label: 'Host', sort: 'host', cls: 'nw', render: (x) => h('span', {}, h('b', {}, x.hostname || x.asset_id), ' ', demoTag(x)) }, { label: 'Type', sort: 'type', cls: 'nw', render: (x) => h('span', { class: 'badge ' + (x.type === 'server' ? 'b-ok' : 'b-muted'), title: x.type_source === 'assigned' ? 'Assigned' : 'Inferred from the operating system' }, x.type === 'server' ? 'Server' : 'Endpoint') }, { label: 'Endpoint', sort: 'endpoint', cls: 'nw', render: (x) => h('span', { class: 'mono' }, x.endpoint || '—') },
      { label: 'Status', render: (x) => STATUS_BADGE(x.status) }, { label: 'Criticality', render: (x) => (x.criticality ? h('span', { class: 'badge ' + (O.CRIT_CLS[x.criticality] || ''), title: O.CRIT_NOTE }, O.critLabel(x.criticality)) : h('span', { class: 'muted', title: 'Not set: an administrator can set it on the host page' }, '—')) },
      { label: 'OS', cls: 'nw', render: (x) => `${x.os_name || x.kind || ''} ${x.os_version || ''}`.trim() || '—' },
      { label: 'IPs', render: (x) => ((x.ips || []).length ? h('span', { class: 'mono' }, x.ips.slice(0, 2).join(', ')) : '—') },
      { label: 'Alerts', sort: 'alerts', render: (x) => (x.alerts ? h('span', { class: 'cnt' }, count(x.alerts, alertsW), x.critical ? h('span', { class: 'badge b-critical' }, x.critical + ' crit') : null) : '0') },
      { label: 'File changes', sort: 'fim', key: 'fim_changes' }, { label: 'Vulns', sort: 'vulns', render: (x) => (x.vulns ? h('span', { class: 'cnt' }, count(x.vulns, vulnsW), x.vulns_critical ? h('span', { class: 'badge b-critical' }, x.vulns_critical + ' crit') : null) : '0') },
      { label: 'Open ports', sort: 'ports', render: (x) => (x.ports.listeners ? h('span', { class: 'cnt' }, h('span', { style: { paddingRight: (portsW - portDigits(x)) + 'ch' } }, `${x.ports.listeners} (${x.ports.exposed} exposed)`), x.ports.risky ? h('span', { class: 'badge b-critical' }, x.ports.risky + ' risky') : null) : '—') },
      { label: 'Agent', cls: 'nw', render: (x) => (x.agent_version ? h('span', {}, x.agent_version, x.agent_runtime ? h('div', { class: 'small muted' }, x.agent_runtime) : null) : x.collector || '—') }, { label: 'Last seen', sort: 'seen', cls: 'nw', render: (x) => ago(x.last_seen) }],
      rows, { onRow: (x) => go('assets', { ...R, asset: x.asset_id }), sort: { col: sort, dir: f.order || 'desc' }, onSort: (col) => setF({ sort: col, order: f.sort === col && f.order !== 'asc' ? 'asc' : 'desc' }) }), h('div', { class: 'row export-row flush' }, exportButton('/hosts', c))) : empty('No hosts match.', 'Enroll an agent or run scripts/load-demo.sh'));
    return h('div', { class: 'stats' }, stat('Hosts', d.kpis.hosts, { tone: 'info', icon: '▥' }), stat('Online', d.kpis.online, { sub: `${d.kpis.stale} stale · ${d.kpis.offline} offline`, tone: 'ok', icon: '●' }),
      stat('With critical alerts', d.kpis.with_critical, { tone: d.kpis.with_critical ? 'crit' : 'ok', icon: '✖' }), stat('With risky open ports', d.kpis.with_risky_ports, { tone: d.kpis.with_risky_ports ? 'high' : 'ok', icon: '⇄', href: href('ports', { verdict: 'risky' }) }),
      stat('With vulnerabilities', d.kpis.with_vulns, { tone: d.kpis.with_vulns ? 'med' : 'ok', icon: '✱', href: href('vulnerabilities') }));
  });
  return out;
}

// Criticality, environment, owner and tags (docs/assets.md). Shown to everyone who can read the host; edited by administrators only; the API audits every change.
function hostAttrs(d, id, reload) {
  const at = d.attributes || {}; const box = h('div', { class: 'row small hostattrs', style: { gap: '8px', marginTop: '6px', alignItems: 'center' } });
  box.append(...[at.criticality ? h('span', { class: 'badge ' + (O.CRIT_CLS[at.criticality] || ''), title: O.CRIT_NOTE }, 'Criticality: ' + O.critLabel(at.criticality)) : h('span', { class: 'muted', title: O.CRIT_NOTE }, 'Criticality: not set'),
    at.environment ? h('span', { class: 'tag' }, at.environment) : null, at.owner ? h('span', {}, 'Owner: ', h('b', {}, at.owner)) : null, ...(at.tags || []).map((t) => h('span', { class: 'tag' }, t)),
    at.updated_by ? h('span', { class: 'muted' }, `set by ${at.updated_by}${at.updated_ts ? ' · ' + ftime(at.updated_ts) : ''}`) : null].filter(Boolean));       // Element.append would write a skipped value as the text "null"
  if (d.attributes_available === false) box.append(h('span', { class: 'muted' }, 'Asset attributes need migration 020 (docs/assets.md).'));
  else if (can('admin')) box.append(h('button', { type: 'button', class: 'mini-btn', onclick: () => editHostAttrs(id, at, reload) }, 'Edit'));
  return box;
}
function editHostAttrs(id, at, reload) {
  modal('Host criticality and ownership', (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' });
    const crit = h('select', { 'aria-label': 'Criticality' }, O.CRITICALITY.map(([v, l]) => h('option', { value: v, selected: (at.criticality || '') === v }, l)));
    const env = h('select', { 'aria-label': 'Environment' }, O.ENVIRONMENT.map(([v, l]) => h('option', { value: v, selected: (at.environment || '') === v }, l)));
    const owner = h('input', { value: at.owner || '', maxlength: 80, 'aria-label': 'Owner', placeholder: 'team or person' });
    const tagsIn = h('input', { value: (at.tags || []).join(', '), 'aria-label': 'Tags', placeholder: 'e.g. pci, payments' });
    const go1 = h('button', { class: 'primary' }, 'Save');
    go1.addEventListener('click', async () => {
      err.textContent = ''; const t = O.parseTags(tagsIn.value); if (t.error) { err.textContent = t.error; return; }
      go1.disabled = true;
      try { await api('/hosts/' + encodeURIComponent(id) + '/attributes', { method: 'POST', body: { criticality: crit.value, environment: env.value, owner: owner.value, tags: t.tags } }); close(); toast('Saved and recorded in the audit log'); reload(); }
      catch (e) { err.textContent = e.message; go1.disabled = false; }
    });
    put(b, h('div', { class: 'notice' }, O.CRIT_NOTE), h('label', { class: 'fl' }, 'Criticality', crit), h('label', { class: 'fl' }, 'Environment', env), h('label', { class: 'fl' }, 'Owner', owner), h('label', { class: 'fl' }, 'Tags', tagsIn), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
  });
}
// ------------------------------------------------------------------ Host Overview: one consolidated page of what is known about a host and what its agent reports
function hostOverview(f, body) {
  const id = f.asset; const box = h('div', { class: 'ho' }); body.append(box);
  const none = (text = HO.NOT_REPORTED) => h('span', { class: 'dim' }, text);
  const val = (v, text) => (HO.present(v) ? v : none(text));
  const at = (t, text = 'Not recorded') => (t ? h('span', { title: ago(t) }, ftimeFull(t)) : none(text));
  const when = (t) => (t ? h('span', {}, ftime(t), h('span', { class: 'muted small' }, ` (${ago(t)})`)) : none('Not recorded'));
  const badge = (cls, text, title) => h('span', { class: 'badge ' + cls, title: title || null }, text);
  const dl = (pairs) => h('dl', { class: 'kv' }, pairs.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)]));
  const note = (text) => h('div', { class: 'muted small panel-help' }, text);
  const tabLink = (tab, text) => h('a', { class: 'small', href: href('assets', { asset: id, tab, range: f.range, from: f.from, to: f.to }) }, text);
  const unread = (what) => h('div', { class: 'state err', role: 'alert' }, h('div', {}, `${what} could not be loaded. This does not mean there are none.`), h('button', { type: 'button', onclick: () => render() }, 'Retry'));
  const list = (rows, what, emptyText, draw) => (rows === null ? unread(what) : rows.length ? draw(rows) : empty(emptyText));

  section(box, () => api('/hosts/' + encodeURIComponent(id) + '/overview' + qs({ range: f.range, from: f.from, to: f.to, asof: f.asof })).then((d) => { noteWindow(d.range && d.range.to); setTimeout(restorePosition, 0); return d; }), (d) => {
    const a = d.identity; const r = d.agent.report; const attr = a.attributes || {}; const sum = HO.issueSummary(d.issues); const ci = HO.checkIn(d.agent.heartbeat_age_min, d.stale_min);
    const issuesAnchor = h('div', {});
    const identity = panel('ho.overview', 'Host identity', h('div', {}, dl([
      ['Hostname', val(a.hostname)], ['Asset ID', val(a.asset_id)], ['IP addresses', (a.ips || []).length ? h('span', { class: 'row', style: { gap: '6px' } }, a.ips.map((ip) => ent('ip', ip))) : none()],
      ['Operating system', val([a.os_name, a.os_version].filter(Boolean).join(' '))], ['Architecture', val(r && r.os_arch)], ['Asset kind', val(a.kind)],
      ['Environment', !a.attributes_available ? none('Console settings unavailable') : attr.environment ? h('span', {}, attr.environment, h('span', { class: 'muted small' }, ' · set in the console, not by the agent')) : none('Not set in the console')],
      ['Status', h('span', {}, STATUS_BADGE(a.status), h('div', { class: 'muted small' }, `${HO.STATUS_RULE[a.status] || ''} Worked out by the platform.`))],
      ['First seen', at(a.first_seen)], ['Last data received', at(a.last_seen)]]),
      note('The agent reports the address it uses to reach the network. Other addresses on the host may not be listed.')));
    const st = (r && r.stats) || {}; const num_ = (v) => (v === null || v === undefined ? none() : num(v));
    const agent = panel('ho.overview', 'Agent', h('div', {}, dl([
      ['Check-in', h('span', {}, badge(ci.tone, ci.label), h('div', { class: 'muted small' }, `Based on the last heartbeat; the agent does not report a connection state. "Checking in" means within ${d.stale_min} minutes.`))],
      ['Last heartbeat', at(a.last_heartbeat)], ['Collector', val((r && r.collector) || a.collector)], ['Agent version', val((r && r.version) || a.agent_version)], ['Runtime', val((r && r.runtime) || a.agent_runtime)], ['Agent ID', val((r && r.agent_id) || a.agent_id)],
      ['Agent uptime', r && r.uptime_s !== null ? HO.uptime(r.uptime_s) : none()], ['Enabled collectors', r && r.collectors ? (r.collectors.length ? r.collectors.join(', ') : 'The agent reports none enabled') : none()],
      ['TLS to server', r && r.tls_enabled !== null ? (r.tls_enabled ? 'Enabled' : 'Not enabled') : none()]]),
      h('h4', {}, 'Delivery, as counted by the agent since it started'),
      h('div', { class: 'ho-delivery' }, dl([['Events sent', num_(st.sent_events)], ['Send failures', num_(st.send_failures)], ['Rejected by server', num_(st.rejected_events)], ['Discarded by agent', num_(st.dropped_events)], ['Batches waiting to send', num_(st.spool_batches)], ['Last send error', val(st.last_error, r && st.last_error === '' ? 'None reported' : HO.NOT_REPORTED)]])),
      r ? note(`From the heartbeat received ${ftimeFull(r.reported_ts)} (${ago(r.reported_ts)}).`) : h('div', { class: 'cond-warn' }, d.agent.report_state === 'not_installed' ? 'Heartbeat details are not available: the platform table for them is not installed or readable (migration 022).' : d.agent.report_state === 'error' ? 'Heartbeat details could not be read. Reload to try again.' : 'No heartbeat details have been stored for this host yet.')));

    const types = panel('ho.overview', 'What is collected', h('div', {}, note(`Latest stored data for each kind. Counts cover the last ${d.window_days} days, or the latest snapshot. The time range above does not change this section.`),
      fitTable([
        { key: 'label', w: 220, keep: true, label: 'Data type', render: (x) => h('span', {}, h('b', {}, x.label), h('div', {}, tabLink(x.tab, 'View records ›'))) },
        { key: 'status', w: 160, keep: true, label: 'Status', render: (x) => { const [cls, text, help] = HO.dataStatus(x.status); return badge(cls, text, help); } },
        { key: 'agent', w: 200, flex: true, label: 'Agent setting', render: (x) => h('span', {}, HO.collectorText(x)) },
        { key: 'records', w: 150, prio: 2, label: 'Stored', render: (x) => (x.records === null ? none('Unknown') : h('span', {}, num(x.records), x.note ? h('div', { class: 'muted small' }, x.note) : null)) },
        { key: 'newest', w: 190, prio: 1, label: 'Most recent update', render: (x) => when(x.newest) }], d.data_types),
      note('"Enabled" means the collector is switched on in the agent settings. The agent reports health only for the log sources below.')));

    const sources = panel('ho.overview', 'Log source health', h('div', {}, list(d.sources, 'Log source health', 'No log source health or system log records are stored for this host.', (rows) => fitTable([
      { key: 'channel', w: 220, flex: true, label: 'Source', render: (x) => h('span', {}, h('b', { class: 'mono' }, x.channel || x.id), x.detail ? h('div', { class: 'small' }, x.detail) : null) },
      { key: 'status', w: 150, keep: true, label: 'Health', render: (x) => badge(HO.SOURCE_TONE[x.status] || 'b-muted', HO.words(x.status), d.source_status_text[x.status]) },
      { key: 'poll', w: 170, prio: 1, label: 'Last checked by agent', render: (x) => when(x.last_poll && !String(x.last_poll).startsWith('1970') ? x.last_poll : null) },
      { key: 'event', w: 170, prio: 2, label: 'Last event', render: (x) => when(x.last_event && !String(x.last_event).startsWith('1970') ? x.last_event : null) },
      { key: 'n', w: 100, prio: 3, label: 'Stored, 24 h', render: (x) => num(x.events_24h) }], rows))));

    const act = d.activity;
    const alerts = panel('ho.overview', 'Recent alerts', h('div', {}, list(act.alerts, 'Recent alerts', 'No alerts in the selected time range.', (rows) => fitTable([
      fit('ts', { label: 'Time', keep: true, render: (x) => ftime(x.ts) }), fit('level', { label: 'Level', keep: true, render: (x) => levelBadge(x.level) }),
      fit('description', { label: 'Alert', flex: true, render: (x) => h('button', { type: 'button', class: 'lnk', onclick: () => alertDrawer(x.alert_id) }, x.description || x.rule_id || x.alert_id) }),
      fit('rule_id', { label: 'Rule', prio: 1, render: (x) => x.rule_id || none('Not recorded') })], rows, { onRow: (x) => alertDrawer(x.alert_id) })), tabLink('alerts', 'All alerts for this host ›')));
    const events = panel('ho.overview', 'Recent events', h('div', {}, list(act.events, 'Recent events', 'No events in the selected time range.', (rows) => fitTable([
      fit('ts', { label: 'Time', keep: true, render: (x) => ftime(x.ts) }), fit('message', { label: 'Log message', flex: true, render: msgLink }),
      fit('family', { label: 'Event type', prio: 1, render: (x) => x.family }), fit('severity', { label: 'Severity', prio: 2, render: (x) => (x.severity ? levelBadge(x.severity) : '0') })], rows, { onRow: (x) => openEvent('events', x.event_id) })), tabLink('events', 'All events for this host ›')));
    const changes = panel('ho.overview', 'Recent file changes', h('div', {}, list(act.changes, 'Recent file changes', 'No file changes recorded in the selected time range.', (rows) => fitTable([
      fit('ts', { label: 'Time', keep: true, render: (x) => ftime(x.ts) }), { key: 'path', w: 260, flex: true, label: 'File', render: (x) => eventLink('events', x.event_id, h('span', { class: 'mono' }, x.path), { class: 'ev-msg-link' }) },
      { key: 'change_type', w: 100, keep: true, label: 'Change', render: (x) => x.change_type }, fit('severity', { label: 'Severity', prio: 1, render: (x) => (x.severity ? levelBadge(x.severity) : '0') })], rows, { onRow: (x) => openEvent('events', x.event_id) })),
      note('File changes come from file integrity monitoring. Changes to software, processes or settings are not recorded as changes.'), tabLink('files', 'All file changes ›')));

    const resNote = HO.resourceNotice(r, d.agent.report_state);
    const old = r && r.reported_ts && d.agent.heartbeat_age_min !== null && (Date.now() - Date.parse(r.reported_ts.replace(' ', 'T') + 'Z')) / 60000 > d.stale_min;
    const resources = panel('ho.overview', 'Resource usage', h('div', {}, resNote ? h('div', { class: 'cond-warn' }, resNote) : null,
      old ? h('div', { class: 'cond-warn' }, 'These readings are old: they do not describe the host now.') : null,
      h('div', { class: 'ho-res' }, HO.resourceCards(r, d.agent.report_state).map((c) => h('div', { class: 'ho-metric' + (c.value === null ? ' ho-none' : '') }, h('b', {}, c.name),
        c.value === null ? h('div', {}, badge('b-muted', HO.NOT_REPORTED)) : h('div', { class: 'ho-value' }, c.value),
        c.percent === null ? null : h('div', { class: 'ho-meter', role: 'meter', 'aria-label': c.name, 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(c.percent) }, h('span', { style: { width: c.percent + '%' } })),
        c.lines.map((l) => h('div', { class: 'muted small' }, l)), c.why ? h('div', { class: 'muted small' }, c.why) : null))),
      !resNote ? note(`Latest reading only, from the heartbeat received ${ftimeFull(r.reported_ts)} (${ago(r.reported_ts)}). No history is kept. The time range above does not change this section.`) : null));

    const problems = panel('ho.overview', 'Collection issues', h('div', {}, !d.issues.complete ? h('div', { class: 'cond-warn', role: 'status' }, 'Some checks could not be made, so this list may be incomplete.') : null,
      d.issues.items.length ? h('ul', { class: 'ho-issues' }, d.issues.items.map((i) => { const [cls, label] = HO.SEVERITY[i.severity] || HO.SEVERITY.info;
        return h('li', {}, h('div', { class: 'row' }, badge(cls, label), h('b', {}, i.title)), i.explanation ? h('div', {}, i.explanation) : null, i.detail ? pre(i.detail) : null,
          h('div', { class: 'muted small' }, i.from === 'agent' ? 'Reported by the agent' : 'Found by the platform', i.at ? ` · ${ftimeFull(i.at)}` : '')); }))
        : empty(d.issues.complete ? 'No collection issues were found.' : 'No issues were found in the checks that could be made.', 'This does not prove that everything on the host is collected.'),
      note('Current state; the time range above does not change this section.')));

    return h('div', {},
      h('div', { class: 'notice ho-summary ho-' + sum.tone, role: 'status' }, h('span', {}, sum.text), h('button', { type: 'button', class: 'lnk', onclick: () => issuesAnchor.scrollIntoView({ block: 'start' }) }, 'See collection issues')),
      h('div', { class: 'ev-grid' }, identity, agent), types, sources,
      h('h3', { class: 'ho-h' }, 'Host activity'), note('The newest 10 of each within the selected time range.'), alerts, events, changes,
      resources, issuesAnchor, problems,
      h('div', { class: 'muted small' }, `Page data read ${ftimeFull(d.generated)}.`));
  }, 'Nothing is known about this host.', 'Loading the host overview…');
}
function hostView(f) {
  const id = f.asset; const out = h('div', {}); const tab = f.tab || 'overview'; const R = { range: f.range, from: f.from, to: f.to, demo: f.demo };
  const c = { asset: id, range: f.range, from: f.from, to: f.to };
  const headBox = h('div', {}); const body = h('div', {});
  out.append(h('div', { class: 'row' }, h('a', { href: '#/assets' }, '← All hosts')), headBox, toolbar(f, { noAsset: true, search: false }),
    tabsBar(f, [['overview', 'Overview'], ['summary', 'Summary'], ['alerts', 'Alerts'], ['files', 'File changes'], ['ports', 'Open ports'], ['vulns', 'Vulnerabilities'], ['processes', 'Processes'], ['network', 'Network'], ['software', 'Software'], ['containers', 'Containers'], ['events', 'Events']]), body);
  const P = (pid, title, el, actions) => panel(pid, title, el, actions);
  const T = (list, cols, opts) => (list.length ? table(cols, list, opts) : null);
  const lst = (pid, title, url, cols, opts = {}) => { const box = h('div', {}); body.append(panel(pid, title, box, opts.actions)); section(box, () => api(url), (d) => {
    const rows = opts.rows ? opts.rows(d) : d.rows; return rows.length ? h('div', {}, table(cols, rows, opts.table), d.total !== undefined ? pager(d.total, d.limit, d.offset, (o) => setF({ offset: o })) : null) : null; }, opts.emptyMsg || 'Nothing recorded for this host in this view.'); };
  const search = (hint) => h('input', { type: 'search', placeholder: hint, value: f.q || '', 'aria-label': 'Search', onkeydown: (e) => e.key === 'Enter' && setF({ q: e.target.value }) });
  let info = null;
  const loadHead = () => section(headBox, () => api('/hosts/' + encodeURIComponent(id) + '/summary' + qs(c)), (d) => {
    info = d; const a = d.asset;
    return h('div', { class: 'hosthead' }, h('div', { class: 'row' }, h('h2', {}, a.hostname || a.asset_id), STATUS_BADGE(a.status), demoTag(a)),
      h('div', { class: 'muted row', style: { gap: '4px' } }, `${a.os_name || a.kind || ''} ${a.os_version || ''} ·`, (a.ips || []).length ? (a.ips || []).slice(0, 4).map((ip) => ent('ip', ip)) : 'no IPs reported', ` · agent ${a.agent_version || '—'} (${a.agent_runtime || a.collector || '—'}) · first seen ${ftime(a.first_seen)} · last seen ${ago(a.last_seen)} · inventory ${a.last_inventory && ago(a.last_inventory) || '—'}`), hostAttrs(d, id, loadHead));
  });
  loadHead();
  if (tab === 'overview') {
    hostOverview(f, body);
  } else if (tab === 'summary') {
    const sev = h('div', {}), trend = h('div', {}), pv = h('div', {}), fv = h('div', {}), vs = h('div', {}), ru = h('div', {}), ta = h('div', {}), kp = h('div', {}), fam = h('div', {});
    body.append(kp, h('div', { class: 'grid g21' }, P('ho.summary', 'Alerts over time', trend), P('ho.summary', 'Alert severity', sev)),
      h('div', { class: 'grid g3x' }, P('ho.summary', 'Open-port assessment', pv), P('ho.summary', 'File changes by type', fv), P('ho.summary', 'Vulnerabilities by severity', vs)),
      h('div', { class: 'grid g3x' }, P('ho.summary', 'Top rules on this host', ru), P('ho.summary', 'MITRE tactics', ta), P('ho.summary', 'Events by source', fam)));
    section(kp, () => api('/hosts/' + encodeURIComponent(id) + '/summary' + qs(c)), (d) => {
      const k = d.kpis; const tabHref = (t, extra) => href('assets', { ...R, asset: id, tab: t, ...(extra || {}) });
      trend.replaceChildren(lineChart(d.alertVolume, { bucket: d.range.bucket, order: ['low', 'medium', 'high', 'critical'], onSelect: timeSel(f) }) || empty('No alerts for this host in range.'));
      sev.replaceChildren(donut(sumBy(d.alertVolume, SEVORDER), { colorFn: SEVCOL, center: { value: num(k.alerts), label: 'alerts' } }) || empty('No alerts.'));
      pv.replaceChildren(donut(d.ports.verdicts.map((x) => ({ ...x, label: VLABEL[x.k] || x.k })), { colorFn: (i) => VCOL[i.k], onClick: () => setF({ tab: 'ports' }), center: { value: String(d.ports.total), label: 'listeners' } }) || empty('No listener data.', 'Needs an inventory snapshot from the agent.'));
      fv.replaceChildren(donut(sumBy(d.fimVolume, ['created', 'modified', 'deleted']), { colorFn: (i) => BAND_COLORS[i.k], onClick: () => setF({ tab: 'files' }) }) || empty('No file changes in range.'));
      vs.replaceChildren(donut(d.vulnBySeverity.sort((a, b) => SEVORDER.indexOf(a.k) - SEVORDER.indexOf(b.k)), { colorFn: SEVCOL, onClick: () => setF({ tab: 'vulns' }) }) || empty('No active vulnerabilities.'));
      ru.replaceChildren(barList(d.rules, { colorFn: (i) => SEVCOL({ k: band(i.level) }), onClick: () => setF({ tab: 'alerts' }) }) || empty('No rules fired.'));
      ta.replaceChildren(barList(d.tactics) || empty('No ATT&CK-mapped alerts.'));
      fam.replaceChildren(barList(d.families) || empty('No events.'));
      return h('div', { class: 'stats stats-8' }, stat('Alerts', Number(k.alerts), { sub: `${k.critical} critical · ${k.high} high`, tone: Number(k.critical) ? 'crit' : Number(k.high) ? 'high' : 'ok', icon: '⚠', href: tabHref('alerts') }),
        stat('File changes', d.fimVolume.reduce((a, r) => a + Number(r.n), 0), { sub: `${d.fim.files} monitored files`, tone: 'med', icon: '▤', href: tabHref('files') }),
        stat('Open ports', d.ports.total, { sub: `${d.ports.exposed} exposed`, tone: (d.ports.verdicts.find((x) => x.k === 'risky') || {}).n ? 'crit' : 'info', icon: '⇄', href: tabHref('ports') }),
        stat('Vulnerabilities', d.vulnBySeverity.reduce((a, r) => a + Number(r.n), 0), { sub: `${d.vulnBySeverity.reduce((a, r) => a + Number(r.exploited || 0), 0)} known exploited`, tone: (d.vulnBySeverity.find((x) => x.k === 'critical') || {}).n ? 'crit' : 'info', icon: '✱', href: tabHref('vulns') }),
        stat('Processes', d.processes, { sub: d.processes_ts ? 'snapshot ' + ago(d.processes_ts) : 'no snapshot', tone: 'info', icon: '⚙', href: tabHref('processes') }),
        stat('Network sockets', Number(d.network.conns || 0), { sub: `${d.network.remotes || 0} remote IPs`, tone: 'info', icon: '⇆', href: tabHref('network') }),
        stat('Software', d.software, { tone: 'info', icon: '▦', href: tabHref('software') }), stat('Containers', Number(d.containers.n), { sub: `${d.containers.privileged} privileged`, tone: Number(d.containers.privileged) ? 'high' : 'info', icon: '▣', href: tabHref('containers') }));
    });
  } else if (tab === 'alerts') {
    lst('se.alerts', 'Alerts', '/alerts' + qs({ ...c, limit: 25, offset: f.offset, sort: f.sort, order: f.order }), [{ label: 'Time', sort: 'ts', render: (x) => ftime(x.ts) }, { label: 'Level', sort: 'level', render: (x) => levelBadge(x.level) }, { label: 'Rule', render: (x) => h('span', { class: 'mono' }, x.rule_id) },
      { label: 'Description', key: 'description' }, { label: 'User', key: 'user' }, { label: 'Source', key: 'src_ip' }, { label: 'Tactics', render: (x) => tags(x.mitre_tactics) }, { label: 'Status', render: (x) => h('span', { class: 'badge b-muted' }, x.status) }],
      { table: { onRow: (x) => alertDrawer(x.alert_id), sort: sortOf(f, 'ts'), onSort: onSort(f) }, emptyMsg: 'No alerts for this host in the selected range.' });
  } else if (tab === 'files') {
    lst('fim.changes', 'Files modified on this host', '/fim/changes' + qs({ ...c, limit: 25, offset: f.offset, sort: f.sort, order: f.order, q: f.q }), [{ label: 'Time', sort: 'ts', render: (x) => ftime(x.ts) }, { label: 'Path', sort: 'path', render: (x) => h('span', { class: 'mono' }, x.path) },
      { label: 'Change', render: (x) => h('span', { class: 'badge b-' + (x.change_type === 'deleted' ? 'high' : x.change_type === 'created' ? 'ok' : 'medium') }, x.change_type) }, { label: 'Old → new SHA-256', render: (x) => h('span', { class: 'mono' }, `${short(x.old_sha256, 8) || '—'} → ${short(x.new_sha256, 8) || '—'}`) },
      { label: 'Owner / user', render: (x) => x.new_owner || x.old_owner || x.user }, { label: 'Sev', sort: 'severity', render: (x) => (x.severity ? levelBadge(x.severity) : '') }], { table: { onRow: (x) => eventDrawer(x.event_id), sort: sortOf(f, 'ts'), onSort: onSort(f) }, actions: search('path contains…'), emptyMsg: 'No file changes on this host in the selected range.' });
    lst('fim.baseline', 'Monitored files (baseline status)', '/fim/baseline' + qs({ asset: id, demo: f.demo }), [{ label: 'Path', render: (x) => h('span', { class: 'mono' }, x.path) }, { label: 'State (last report)', render: (x) => { const [tone, label] = IM.baselineInfo(x.state); return h('span', { class: 'badge ' + tone }, label); } },
      { label: 'Baseline SHA-256', render: (x) => h('span', { class: 'mono' }, short(x.baseline_sha, 12) || '—') }, { label: 'Current SHA-256', render: (x) => h('span', { class: 'mono' }, short(x.current_sha, 12) || '—') }, { label: 'Changes', key: 'changes' }, { label: 'Last change', render: (x) => (x.changes ? ftime(x.last_change) : '—') }], { emptyMsg: 'No monitored files.' });
  } else if (tab === 'ports') {
    lst('pt.table', 'Open ports on this host', '/dashboards/ports' + qs({ asset: id, demo: f.demo }), [{ label: 'Assessment', render: (x) => vBadge(x.verdict) }, { label: 'Port', render: (x) => h('span', { class: 'mono nowrap' }, `${x.port}/${x.proto.replace(/6$/, '')}`) }, { label: 'Service', key: 'service' },
      { label: 'Process', render: (x) => (x.process ? `${x.process}${x.pid ? ' (' + x.pid + ')' : ''}` : '—') }, { label: 'Bound to', render: (x) => h('span', { class: 'mono' }, x.ip || '*') }, { label: 'Recommendation', key: 'recommendation' }],
      { actions: h('a', { href: href('ports', { asset: id }) }, 'Open in Network Ports ›'), emptyMsg: 'No listener data for this host yet.' });
  } else if (tab === 'vulns') {
    lst('vu.findings', 'Vulnerabilities on this host', '/vuln/findings' + qs({ asset: id, status: 'active', limit: 25, offset: f.offset, sort: f.sort, order: f.order }), [{ label: 'CVE', render: (x) => h('b', {}, x.cve_id) }, { label: 'Severity', sort: 'severity', render: (x) => sevBadge(x.severity) }, { label: 'CVSS', sort: 'cvss', key: 'cvss' },
      { label: 'Package', render: (x) => `${x.package} ${x.installed}` }, { label: 'Fixed in', render: (x) => x.fixed_version || '—' }, { label: 'Exploit', render: (x) => (x.exploit_known ? h('span', { class: 'badge b-high' }, 'known') : '—') }, { label: 'Age', render: (x) => x.age_days + 'd' }],
      { table: { onRow: (x) => vulnDrawer(x.finding_id), sort: sortOf(f, 'cvss'), onSort: onSort(f) }, emptyMsg: 'No active vulnerabilities on this host.' });
  } else if (tab === 'processes') {
    lst('ho.processes', 'Processes (latest snapshot)', `/hosts/${encodeURIComponent(id)}/processes` + qs({ q: f.q, limit: 100, offset: f.offset, sort: f.sort, order: f.order }), [{ label: 'PID', sort: 'pid', key: 'pid' }, { label: 'PPID', key: 'ppid' }, { label: 'Name', sort: 'name', render: (x) => h('b', {}, x.name) },
      { label: 'User', sort: 'user', key: 'user' }, { label: 'Executable', render: (x) => h('span', { class: 'mono' }, x.exe || '—') }, { label: 'Command line', render: (x) => h('span', { class: 'mono' }, x.cmdline || '') }],
      { table: { sort: sortOf(f, 'pid'), onSort: onSort(f) }, actions: search('name, path, user…'), emptyMsg: 'No process snapshot for this host yet.' });
  } else if (tab === 'network') {
    lst('ho.network', 'Network connections (latest snapshot)', `/hosts/${encodeURIComponent(id)}/network`, [{ label: 'Proto', key: 'proto' }, { label: 'State', render: (x) => h('span', { class: 'badge b-muted' }, x.state) }, { label: 'Local', render: (x) => h('span', { class: 'mono' }, `${x.local_ip}:${x.local_port}`) },
      { label: 'Remote', render: (x) => h('span', { class: 'mono' }, x.remote_ip ? `${x.remote_ip}:${x.remote_port}` : '—') }, { label: 'Process', render: (x) => (x.process ? `${x.process} (${x.pid})` : '—') }, { label: 'Threat intel', render: (x) => (Number(x.ioc) ? h('a', { class: 'badge b-critical', href: href('threat-intel', { q: x.remote_ip }) }, 'IOC match') : '') }], { emptyMsg: 'No active (non-listening) connections in the latest snapshot.' });
  } else if (tab === 'software') {
    lst('ho.software', 'Installed software (latest snapshot)', `/hosts/${encodeURIComponent(id)}/software` + qs({ q: f.q, limit: 100, offset: f.offset, sort: f.sort, order: f.order }), [{ label: 'Package', sort: 'name', render: (x) => h('b', {}, x.name) }, { label: 'Version', sort: 'version', key: 'version' }, { label: 'Arch', key: 'arch' }, { label: 'Vendor', key: 'vendor' }, { label: '', render: (x) => h('a', { class: 'small', href: packageHref({ name: x.name, asset: id, version: x.version }), 'aria-label': `Vulnerabilities of ${x.name} ${x.version} on this host` }, 'vulnerabilities ›') }],
      { table: { sort: sortOf(f, 'name'), onSort: onSort(f) }, actions: search('package name…'), emptyMsg: 'No software inventory for this host yet.' });
  } else if (tab === 'containers') {
    lst('ct.workloads', 'Containers on this host', '/containers/inventory' + qs({ asset: id, demo: f.demo }), [{ label: 'Name', key: 'name' }, { label: 'Image', key: 'image' }, { label: 'State', key: 'state' }, { label: 'Privileged', render: (x) => (x.privileged ? h('span', { class: 'badge b-critical' }, 'yes') : 'no') }], { emptyMsg: 'No containers reported for this host.' });
  } else {
    const hostEvents = h('div', {}); out.append(panel('se.events', 'Events on this host', hostEvents, search('search text…')));
    section(hostEvents, () => api('/events' + qs({ ...c, asof: f.asof, limit: 50, offset: f.offset, sort: f.sort, order: f.order, q: f.q, family: f.family })).then((d) => { noteWindow(d.as_of); setTimeout(restorePosition, 0); return d; }), (d) => (d.rows.length ? h('div', {}, fitTable([
      fit('ts', { label: 'Time', keep: true, sort: 'ts', render: (x) => ftime(x.ts) }), fit('severity', { label: 'Severity', keep: true, sort: 'severity', render: (x) => (x.severity ? levelBadge(x.severity) : h('span', { class: 'muted' }, '0')) }),
      fit('message', { label: 'Log message', flex: true, render: msgLink }), fit('family', { label: 'Event type', prio: 1, sort: 'family', render: (x) => x.family }), fit('rule_description', { label: 'Rule', prio: 2, render: (x) => x.rule_description || '' })], d.rows, { onRow: (x) => eventDrawer(x.event_id), sort: sortOf(f, 'ts'), onSort: onSort(f) }),
      pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }))) : null), 'No events from this host match. Widen the time range or clear the search.', 'Searching events…');
  }
  return out;
}

// ------------------------------------------------------------------ admin

// ------------------------------------------------------------------ incidents (related alerts grouped across sources; analysts review, correct, dismiss, escalate, give feedback)
const INC_STATUS = { new: ['b-medium', 'New'], investigating: ['b-ok', 'Investigating'], escalated: ['b-critical', 'Escalated'], dismissed: ['b-muted', 'Dismissed'], resolved: ['b-low', 'Resolved'] };
const CONF_CLS = { high: 'b-ok', medium: 'b-medium', low: 'b-muted' };
const AREA_LABEL = { endpoint: 'Endpoint', identity: 'Identity', network: 'Network', application: 'Application', cloud: 'Container / cloud' };
const STAGES = ['reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation', 'defense-evasion', 'stealth', 'defense-impairment', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact'];
const stageLabel = (s) => (s ? s.replace(/-/g, ' ') : '—');
const statusBadge = (s) => { const [c, l] = INC_STATUS[s] || ['b-muted', s]; return h('span', { class: 'badge ' + c }, l); };
const confBadge = (c) => h('span', { class: 'badge ' + (CONF_CLS[c] || ''), title: 'How well independent evidence supports that something real happened (not a probability)' }, c + ' confidence');
const areaTags = (a) => h('span', { class: 'row', style: { gap: '4px' } }, (a || []).map((x) => h('span', { class: 'tag' }, AREA_LABEL[x] || x)));
const ZERO_TS = (t) => !t || String(t).startsWith('1970');

function incidentsPage(f) {
  if (f.open) return incidentInvestigation(f, INV_UI);      // #/incidents?open=<id> (Slack and report links) is redirected to #/incident?id=<id> by movedRoute; this is the fallback
  const out = h('div', { class: 'incidents' });
  const sel = (label, key, opts, def) => h('label', {}, label, h('select', { onchange: (e) => setF({ [key]: e.target.value }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[key] || def) === v }, l))));
  const extra = [sel('Status', 'status', [['open', 'Open'], ['all', 'All'], ['new', 'New'], ['investigating', 'Investigating'], ['escalated', 'Escalated'], ['dismissed', 'Dismissed'], ['resolved', 'Resolved']], 'open'),
    sel('Severity', 'severity', [['', 'Any'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], ''), sel('Confidence', 'confidence', [['', 'Any'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']], ''),
    sel('Show', 'alerted', [['', 'All incidents'], ['1', 'Alerted only']], ''), sel('Owner', 'owner', O.OWNER_FILTERS, ''), sel('Sort', 'sort', [['', 'Priority'], ['severity', 'Severity'], ['due', 'Due date'], ['updated', 'Latest activity']], '')];
  out.append(head('Incidents', 'Related alerts from every telemetry area, grouped by shared hosts, users and addresses over time. Severity, confidence, timeline and evidence are computed by fixed rules from stored alerts; the AI analysis is a separate, labelled advisory layer.'),
    toolbar(f, { noAsset: true, extra, searchHint: 'title, host, user, IP…' }), h('p', { class: 'muted small' }, 'Incidents are grouped automatically. To build your own case from alerts, use ', h('a', { href: href('security-events', { tab: 'investigations' }) }, 'Investigations'), '. Containment requests are tracked under ', h('a', { href: href('response') }, 'Response Actions'), '.'));
  const kp = h('div', {}), body = h('div', {});
  out.append(kp, panel('incidents.list', 'Incidents', body));
  const PAGE = 25, off = Number(f.offset || 0);
  section(body, () => api('/incidents' + qs({ ...common(f), q: f.q, status: f.status || 'open', severity: f.severity, confidence: f.confidence, alerted: f.alerted, ...O.ownerParams(f.owner), sort: f.sort, limit: PAGE, offset: off })), (d) => {
    const o = d.facets.open_by_severity || {};
    kp.replaceChildren(h('div', { class: 'kpis' }, ...['critical', 'high', 'medium', 'low'].map((s) => kpi(`Open ${s}`, Number(o[s] || 0), null, null, s === 'critical' ? 'b-critical' : '')), kpi('Unassigned (open)', Number(d.facets.unassigned_open || 0), null, null, ''), kpi('Overdue', Number(d.facets.overdue_open || 0), null, null, Number(d.facets.overdue_open || 0) ? 'b-critical' : '')));
    if (!d.rows.length) return null;
    return h('div', {}, table([
      { label: 'Severity', render: (x) => sevBadge(x.severity) },
      { label: 'Incident', render: (x) => h('div', {}, h('b', {}, x.title), h('div', { class: 'row small', style: { gap: '6px', marginTop: '3px' } }, x.alert_state !== 'none' ? h('span', { class: 'badge b-critical', title: 'An incident alert was raised: severity and confidence met the configured thresholds' }, 'ALERT') : null, areaTags(x.categories), demoTag(x))) },
      { label: 'Confidence', render: (x) => h('span', { class: 'badge ' + (CONF_CLS[x.confidence] || '') }, x.confidence) },
      { label: 'Stage', render: (x) => h('span', { title: 'Furthest ATT&CK tactic the matching rules map to (rule-mapped, not confirmed)' }, stageLabel(x.stage)) },
      { label: 'Entities', render: (x) => h('div', { class: 'small' }, [].concat(x.hosts || []).slice(0, 2).join(', '), (x.users || []).length ? h('div', { class: 'muted' }, 'users: ' + x.users.slice(0, 2).join(', ')) : null, (x.src_ips || []).length ? h('div', { class: 'mono muted' }, x.src_ips.slice(0, 2).join(', ')) : null) },
      { label: 'Alerts', render: (x) => num(x.alert_count) },
      { label: 'Owner / due', cls: 'nw', render: (x) => ownerCell(x) },
      { label: 'Last activity', render: (x) => ftime(x.last_ts) },
      { label: 'Status', render: (x) => h('span', { class: 'row', style: { gap: '4px' } }, statusBadge(x.status), Number(x.actions) && !ZERO_TS(x.last_action_ts) && x.last_ts > x.last_action_ts ? h('span', { class: 'badge b-high', title: 'New evidence arrived after the last analyst action' }, 'new evidence') : null) },
    ], d.rows, { onRow: (x) => setF({ open: x.incident_id, offset: f.offset || '' }), rowClass: (x) => 'sev-' + x.severity }), pager(d.total, PAGE, off, (o2) => setF({ offset: o2 })));
  }, 'No incidents match. Incidents are created when alerts of level 5 or higher share a host, user or address within 30 minutes. Check the status filter, or that agents are sending data.');
  return out;
}

// owner and due date of an incident (docs/incidents.md, "Owner, due date and response actions"): from the append-only action trail, so who set them and when is never lost
function ownerCell(x) {
  const ds = O.dueState(x.due_ts, x.status);
  return h('div', { class: 'small' }, x.assignee ? h('b', {}, x.assignee) : h('span', { class: 'muted' }, 'Unassigned'),
    x.due_ts ? h('div', { class: ds.overdue ? 'sev-high-text' : ds.soon ? '' : 'muted', title: ftimeFull(x.due_ts) }, ds.text) : null,
    x.criticality ? h('div', {}, h('span', { class: 'badge ' + (O.CRIT_CLS[x.criticality] || ''), title: 'Highest criticality among the affected hosts: ' + O.CRIT_NOTE }, x.criticality + ' host')) : null);
}
// The incident detail (formerly one long page here) is the investigation page: public/investigationpage.js, at #/incident?id=…&tab=…. Old #/incidents?open=<id> links are redirected to it.

// ------------------------------------------------------------------ users (Administration > Users) and own-password change
const ROLE_LABEL = { viewer: 'Viewer', analyst: 'Analyst', admin: 'Admin', super_admin: 'Super admin' };
const ROLE_BADGE = { super_admin: 'b-critical', admin: 'b-high', analyst: 'b-medium', viewer: 'b-muted' };
const ROLE_NOTE = { viewer: 'Read-only: dashboards, alerts, hosts and reports.', analyst: 'Viewer, plus triage, investigations, AI analysis and response requests.', admin: 'Analyst, plus approving response actions and Administration (agents, enrollment tokens, pipeline, audit log). Cannot manage users.', super_admin: 'Everything an admin can do, plus creating and managing users and their roles.' };
function pwInput(label) {         // password field with a Show toggle (the administrator's own typing); there is no generator and nothing is ever shown back
  const inp = h('input', { type: 'password', autocomplete: 'new-password', 'aria-label': label, required: true });
  const show = h('input', { type: 'checkbox', 'aria-label': 'Show password', onchange: (e) => { inp.type = e.target.checked ? 'text' : 'password'; } });
  return { inp, show, row: h('span', { class: 'row' }, inp, h('label', { class: 'row small' }, show, 'Show')) };
}
const POLICY = 'At least 12 characters, with at least 3 of: lowercase, uppercase, digit, symbol. No common words, and it must not contain the username.';
// Administration > Users. Reads need view_users (admin), creating an account needs create_users (admin), changing an existing account needs manage_users (super admin); the API enforces all three, this only decides what to draw.
// No password is ever shown, generated or copied here: the administrator types one, it is hashed on the server, and nothing sends it back.
function userCreateModal(d, done) {
  modal('Create user', (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' });
    const name = h('input', { placeholder: 'e.g. analyst@example.com', autocomplete: 'off', 'aria-label': 'Username', maxlength: 64 });
    const roles = d.creatable_roles && d.creatable_roles.length ? d.creatable_roles : (d.assignable_roles && d.assignable_roles.length ? d.assignable_roles : ['viewer']);
    const note = h('div', { class: 'muted small' }, U.ROLE_INFO.viewer);
    const typed = h('input', { autocomplete: 'off', 'aria-label': 'Type the username to confirm', placeholder: 'type the username to confirm' });
    const typedLabel = h('span', {}, 'Confirm an administrator account');
    const typedHint = h('span', { class: 'muted small' }, 'Admin and super admin accounts can change the whole console. Copy the username above into this box (not the password).');
    const typedRow = h('label', { class: 'fl', hidden: true }, typedLabel, typed, typedHint);
    const syncTyped = () => { const u = name.value.trim().toLowerCase(); typed.placeholder = u ? 'type: ' + u : 'type the username to confirm'; typedLabel.textContent = u ? 'Confirm by typing: ' + u : 'Confirm an administrator account'; };
    name.addEventListener('input', syncTyped);
    const role = h('select', { 'aria-label': 'Role', onchange: (e) => { note.textContent = U.ROLE_INFO[e.target.value] || ''; typedRow.hidden = !U.isElevated(e.target.value); syncTyped(); } }, roles.map((r) => h('option', { value: r, selected: r === 'viewer' }, U.ROLE_LABEL[r] || r)));
    const pw = pwInput('Password'); const go1 = h('button', { class: 'primary' }, 'Create user');
    go1.addEventListener('click', async () => {
      err.textContent = ''; const u = name.value.trim().toLowerCase();
      if (U.isElevated(role.value) && !U.confirmMatches(typed.value, u)) { err.textContent = 'The confirmation does not match the username. Type exactly "' + u + '" in the confirmation box (it is not the password).'; typed.focus(); return; }
      go1.disabled = true;
      try {
        await api('/admin/users', { method: 'POST', body: { username: u, role: role.value, password: pw.inp.value, ...(U.isElevated(role.value) ? { confirm: typed.value.trim() } : {}) } });
        pw.inp.value = '';
        put(b, h('div', { class: 'notice', role: 'status' }, 'User created. ', U.PASSWORD_NOTE), kv({ Username: h('b', { class: 'mono' }, u), Role: U.ROLE_LABEL[role.value] || role.value, Status: 'Active', 'Created by': ME.user }), h('div', { class: 'row' }, h('button', { class: 'primary', onclick: () => { close(); done(); } }, 'Done')));
      } catch (e) { err.textContent = e.message; go1.disabled = false; }
    });
    put(b, h('label', { class: 'fl' }, 'Username', name), h('label', { class: 'fl' }, 'Role', role, note, h('span', { class: 'muted small' }, 'Start with the lowest role that does the job; you can raise it later.')), typedRow,
      h('label', { class: 'fl' }, 'Initial password', pw.row, h('span', { class: 'muted small' }, POLICY)), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
    name.focus();
  });
}
// one confirmation for every sensitive change: it says what will change (before -> after) and asks for the username to be typed, which the API requires as well
function userConfirm(spec, user, run, done) {
  modal(spec.title, (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' }); const typed = h('input', { autocomplete: 'off', 'aria-label': 'Type the username to confirm', placeholder: 'type the username here' });
    const go1 = h('button', { class: spec.danger ? 'danger' : 'primary', disabled: true }, spec.action);
    typed.addEventListener('input', () => { go1.disabled = !U.confirmMatches(typed.value, user.username); });
    go1.addEventListener('click', async () => { err.textContent = ''; go1.disabled = true; try { await run(typed.value.trim()); close(); done(); } catch (e) { err.textContent = e.message; go1.disabled = false; } });
    put(b, h('ul', { class: 'plain' }, spec.lines.filter(Boolean).map((l) => h('li', {}, l))), spec.extra || null, h('label', { class: 'fl' }, `Type ${user.username} to confirm`, typed), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
    typed.focus();
  });
}
function userPasswordModal(user, done) {
  modal(`New password for ${user.username}`, (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' }); const pw = pwInput('New password'); const typed = h('input', { autocomplete: 'off', 'aria-label': 'Type the username to confirm', placeholder: 'type the username here' });
    const go1 = h('button', { class: 'primary', disabled: true }, 'Set password'); typed.addEventListener('input', () => { go1.disabled = !U.confirmMatches(typed.value, user.username); });
    go1.addEventListener('click', async () => {
      err.textContent = ''; go1.disabled = true;
      try { await api(`/admin/users/${encodeURIComponent(user.username)}/password`, { method: 'POST', body: { password: pw.inp.value, confirm: typed.value.trim() } }); pw.inp.value = ''; put(b, h('div', { class: 'notice', role: 'status' }, `Password replaced. ${user.username} is signed out everywhere. `, U.PASSWORD_NOTE), h('div', { class: 'row' }, h('button', { class: 'primary', onclick: () => { close(); done(); } }, 'Done'))); }
      catch (e) { err.textContent = e.message; go1.disabled = !U.confirmMatches(typed.value, user.username); }
    });
    put(b, h('ul', { class: 'plain' }, U.describeChange('password', user).lines.map((l) => h('li', {}, l))), h('label', { class: 'fl' }, 'New password', pw.row, h('span', { class: 'muted small' }, POLICY)), h('label', { class: 'fl' }, `Type ${user.username} to confirm`, typed), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
  });
}
function userDrawer(u, d) {
  drawer(`User ${u.username}`, async (b) => {
    const mine = u.username === d.me; const manage = d.can_manage && !u.builtin && !mine; const [sc, sl] = U.statusOf(u);
    const refresh = () => render(); const base = `/admin/users/${encodeURIComponent(u.username)}`;
    const roleSel = h('select', { 'aria-label': 'New role for ' + u.username }, (d.assignable_roles || []).map((r) => h('option', { value: r, selected: r === u.role }, U.ROLE_LABEL[r] || r)));
    const changeRole = h('button', { onclick: () => { if (roleSel.value === u.role) { toast('That is already the role of this account'); return; } const spec = U.describeChange('role', u, { role: roleSel.value });
      userConfirm(spec, u, (c) => api(base + '/role', { method: 'POST', body: { role: roleSel.value, confirm: c } }).then(() => toast(`${u.username} is now ${U.ROLE_LABEL[roleSel.value] || roleSel.value}`)), () => { closeDrawer(); refresh(); }); } }, 'Change role…');
    const off = Number(u.disabled); const toggle = h('button', { class: off ? '' : 'danger', onclick: () => userConfirm(U.describeChange(off ? 'activate' : 'deactivate', u), u, (c) => api(base + '/disabled', { method: 'POST', body: { disabled: !off, confirm: c } }).then(() => toast(off ? `${u.username} reactivated` : `${u.username} deactivated`)), () => { closeDrawer(); refresh(); }) }, off ? 'Reactivate…' : 'Deactivate…');
    const del = h('button', { class: 'danger', onclick: () => userConfirm(U.describeChange('delete', u), u, (c) => api(base + '/delete', { method: 'POST', body: { confirm: c } }).then(() => toast(`${u.username} deleted`)), () => { closeDrawer(); refresh(); }) }, 'Delete…');
    const act = h('div', {}); const activity = h('div', {});
    put(b, h('div', { class: 'row' }, h('span', { class: 'badge ' + (ROLE_BADGE[u.role] || '') }, U.ROLE_LABEL[u.role] || u.role), h('span', { class: 'badge ' + sc }, sl), u.builtin ? h('span', { class: 'badge b-muted', title: 'Managed by the deployment secrets' }, 'built-in') : null, mine ? h('span', { class: 'badge b-low' }, 'you') : null),
      kv({ Username: h('span', { class: 'mono' }, u.username), Role: `${U.ROLE_LABEL[u.role] || u.role}: ${U.ROLE_INFO[u.role] || ''}`, Status: sl + (U.pendingChange(u) ? ` · ${U.PENDING_LABEL.toLowerCase()}` : ''), Created: u.created_ts ? ftimeFull(u.created_ts) : 'built-in login (no creation record)', 'Created by': u.created_by || '', 'Last changed': u.updated_ts ? `${ftimeFull(u.updated_ts)} by ${u.updated_by || '—'}` : '',
        'Password last set': u.pw_ms ? ftimeFull(new Date(Number(u.pw_ms)).toISOString()) : '', 'Last sign-in': u.last_login ? ftimeFull(u.last_login) : U.lastLoginText(u, d.last_login_available) }),
      h('h4', {}, 'Manage'), act, h('h4', {}, 'Activity'), activity);
    if (manage) act.append(h('div', { class: 'row' }, h('label', { class: 'row small' }, 'Role', roleSel), changeRole, toggle, h('button', { onclick: () => userPasswordModal(u, () => { closeDrawer(); refresh(); }) }, 'Reset password…'), del), h('div', { class: 'small muted' }, U.NO_DELETE));
    else act.append(...(u.can_reset_password || u.can_delete ? [h('div', { class: 'row' }, u.can_reset_password ? h('button', { onclick: () => userPasswordModal(u, () => { closeDrawer(); refresh(); }) }, 'Reset password…') : null, u.can_delete ? del : null)] : []), h('div', { class: 'notice' }, u.builtin ? 'A built-in login is managed through the deployment secrets, not here.' : mine ? 'You cannot change your own role or deactivate your own account here.' : 'Read-only: only a super admin can change existing accounts.'), h('div', { class: 'small muted' }, U.NO_DELETE));
    try {
      const a = await api(base + '/activity');
      activity.append(a.rows.length ? table([{ label: 'When', render: (x) => h('span', { title: ftimeFull(x.ts) }, ftime(x.ts)) }, { label: 'What', render: (x) => h('span', {}, U.actionLabel(x.action), h('div', { class: 'muted small' }, U.DIRECTION[x.direction])) }, { label: 'By', render: (x) => (x.direction === 'on' ? x.actor : '') },
        { label: 'Detail (before → after)', render: (x) => h('span', { class: 'small' }, x.detail || '—') }, { label: 'Outcome', render: (x) => h('span', { class: 'badge b-' + (x.outcome === 'ok' ? 'ok' : 'high') }, x.outcome) }, { label: 'From', render: (x) => x.ip || '—' }], a.rows) : empty('No audit records for this account.', 'Nothing has been recorded within the audit log’s retention.'), h('div', { class: 'small muted' }, a.note));
    } catch (e) { activity.append(h('div', { class: 'notice state err', role: 'alert' }, `Activity is unavailable: ${e.message}`)); }
  });
}
function adminUsers(body, f) {
  const q = U.usersQuery(f); const af = U.activeFilters(f); const list = h('div', {}); let data = null;
  const txt = (label, key, ph, type) => h('label', {}, label, h('input', { type: type || 'search', value: f[key] || '', placeholder: ph, 'aria-label': label, onkeydown: (e) => e.key === 'Enter' && setF({ [key]: e.target.value.trim(), uoffset: '' }), onchange: (e) => setF({ [key]: e.target.value.trim(), uoffset: '' }) }));
  const sel = (label, key, opts) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => setF({ [key]: e.target.value, uoffset: '' }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[key] || '') === v }, l))));
  const add = ME.permissions.includes('create_users') ? h('button', { class: 'primary', onclick: () => data && userCreateModal(data, () => render()) }, icon('users'), 'Create user') : null;
  const bar = h('div', { class: 'toolbar', role: 'group', 'aria-label': 'Filter users' }, txt('Search', 'uq', 'username or creator'), sel('Role', 'urole', [['', 'Any role'], ...U.ROLES.map((r) => [r, U.ROLE_LABEL[r]])]), sel('Status', 'ustatus', U.STATUS_OPTIONS), txt('Created from', 'ufrom', 'YYYY-MM-DD', 'date'), txt('Created to', 'uto', 'YYYY-MM-DD', 'date'),
    af.length ? h('button', { class: 'lnk', onclick: () => setF({ uq: '', urole: '', ustatus: '', ufrom: '', uto: '', uoffset: '' }) }, 'Clear filters') : null);
  body.append(h('div', { class: 'panel' }, h('h3', {}, h('span', {}, 'Users'), add), h('div', { class: 'muted small', style: { margin: '0 12px' } }, 'Console accounts: the three built-in logins (from the deployment secrets, never changed here) and the accounts created in this console. Viewer sees data; analyst also triages and requests actions; admin also runs Administration, reads this list and can create accounts; only a super admin changes existing ones.'), bar, list));
  section(list, () => api('/admin/users' + qs(q)).then((d) => { data = d; return d; }), (d) => {
    const c = d.counts; const lead = h('div', { class: 'small muted' }, `${c.total} account${c.total === 1 ? '' : 's'}: ${c.active} active, ${c.disabled} deactivated. ${U.ROLES.map((r) => `${U.ROLE_LABEL[r]} ${c.by_role[r]}`).join(' · ')}. ${d.can_manage ? '' : 'You can create accounts; only a super admin can change existing ones. '}`);
    if (!d.users.length) { const e = U.emptyInfo(d, af.length > 0); return h('div', {}, lead, h('div', { class: 'state', role: 'status' }, h('div', {}, e.msg), h('div', { class: 'muted' }, e.hint), af.length ? h('button', { class: 'lnk', onclick: () => setF({ uq: '', urole: '', ustatus: '', ufrom: '', uto: '', uoffset: '' }) }, 'Clear the filters') : null)); }
    return h('div', {}, lead, d.created_filter_excludes_builtin ? h('div', { class: 'small muted' }, U.CREATED_NOTE) : null, table([
      { label: 'User', sort: 'username', render: (x) => h('span', {}, h('b', {}, x.username), x.builtin ? h('span', { class: 'badge b-muted', title: 'Managed by the deployment secrets' }, 'built-in') : null, x.username === d.me ? h('span', { class: 'badge b-low' }, 'you') : null) },
      { label: 'Role', sort: 'role', tip: 'What the account may do. Hover a role for details.', render: (x) => h('span', { class: 'badge ' + (ROLE_BADGE[x.role] || ''), title: U.ROLE_INFO[x.role] }, U.ROLE_LABEL[x.role] || x.role) },
      { label: 'Status', render: (x) => { const [sc, sl] = U.statusOf(x); return h('span', {}, h('span', { class: 'badge ' + sc }, sl), U.pendingChange(x) ? h('span', { class: 'badge b-medium', title: U.PENDING_TIP }, U.PENDING_LABEL) : null); } },
      { label: 'Created', sort: 'created', render: (x) => (x.created_ts ? h('span', { title: ftimeFull(x.created_ts) }, ftime(x.created_ts), h('div', { class: 'muted small' }, 'by ' + (x.created_by || '—'))) : h('span', { class: 'muted small' }, 'built-in')) },
      { label: 'Last sign-in', sort: 'last_login', tip: 'The newest successful sign-in in the audit log.', render: (x) => (x.last_login ? h('span', { title: ftimeFull(x.last_login) }, ftime(x.last_login)) : h('span', { class: 'muted small' }, U.lastLoginText(x, d.last_login_available))) },
      { label: '', render: (x) => h('span', { class: 'row', style: { gap: '6px', justifyContent: 'flex-end' } }, x.can_reset_password ? h('button', { title: 'Set a new temporary password for this account and sign it out everywhere', onclick: (e) => { e.stopPropagation(); userPasswordModal(x, () => render()); } }, 'Reset password') : null, h('button', { onclick: (e) => { e.stopPropagation(); userDrawer(x, d); } }, 'Open')) }],
    d.users, { onRow: (x) => userDrawer(x, d), sort: { col: f.usort || 'username', dir: f.uorder === 'desc' ? 'desc' : 'asc' }, onSort: (col) => setF({ usort: col, uorder: (f.usort || 'username') === col && f.uorder !== 'desc' ? 'desc' : '', uoffset: '' }) }),
    pager(d.total, d.limit, d.offset, (o) => setF({ uoffset: String(o) }), (n) => setF({ ulimit: String(n), uoffset: '' })), h('p', { class: 'small muted' }, d.note));
  }, 'No users.');
}

function changePassword() {
  modal('Change your password', (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' });
    const cur = h('input', { type: 'password', autocomplete: 'current-password', 'aria-label': 'Current password' }); const n1 = pwInput('New password'); const n2 = h('input', { type: 'password', autocomplete: 'new-password', 'aria-label': 'Repeat new password' });
    const go1 = h('button', { class: 'primary' }, 'Change password');
    go1.addEventListener('click', async () => {
      err.textContent = ''; if (n1.inp.value !== n2.value) { err.textContent = 'the two new passwords do not match'; return; }
      go1.disabled = true;
      try { await api('/auth/password', { method: 'POST', body: { current: cur.value, password: n1.inp.value } }); close(); ME = null; toast('Password changed. Sign in again.'); render(); }
      catch (e) { err.textContent = e.message; go1.disabled = false; }
    });
    put(b, h('label', { class: 'fl' }, 'Current password', cur), h('label', { class: 'fl' }, 'New password', n1.row, h('span', { class: 'muted small' }, POLICY)), h('label', { class: 'fl' }, 'Repeat new password', n2), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
    cur.focus();
  });
}
// a service's status report, one reported field per line (nothing added or left out)
const plainFields = (o) => (o && typeof o === 'object' && !Array.isArray(o)
  ? h('ul', { class: 'pl-fields' }, Object.entries(o).map(([k, v]) => h('li', {}, h('span', { class: 'muted' }, k.replace(/_/g, ' ') + ': '), v === true ? 'yes' : v === false ? 'no' : v === null || v === '' ? 'Not available' : typeof v === 'object' ? JSON.stringify(v) : String(v))))
  : JSON.stringify(o));
function admin(f) {
  const out = h('div', {}); const tab = !f.tab || f.tab === 'deploy' ? 'agents' : f.tab;       // the Agent deployment tab was removed: an old link to it opens the first tab
  out.append(head('Administration'), tabsBar({ ...f, tab }, [['agents', 'Agents & enrollment']].concat((ME.permissions.includes('view_users') || ME.permissions.includes('manage_users')) ? [['users', 'Users']] : [], [['slack', 'Slack notifications'], ['pipeline', 'Pipeline'], ['audit', 'Audit log']])));
  const body = h('div', {}); out.append(body);
  if (tab === 'agents') {
    const list = h('div', {});
    body.append(...tokenPanels(), h('div', { class: 'panel' }, h('h3', {}, 'Enrolled agents & collectors'), list));
    section(list, () => api('/admin/agents'), (d) => d.agents.length ? table([{ label: 'ID', render: (x) => h('span', { class: 'mono' }, x.agent_id) }, { label: 'Kind', key: 'kind' }, { label: 'Host', key: 'hostname' }, { label: 'Version', render: (x) => `${x.version} · ${x.runtime}` }, { label: 'Last seen', render: (x) => (x.last_seen ? ago(new Date(x.last_seen * 1000).toISOString()) : 'never') }, { label: 'State', render: (x) => h('span', { class: 'badge b-' + (x.revoked ? 'critical' : 'ok') }, x.revoked ? 'revoked' : 'active') },
      { label: '', render: (x) => (x.revoked ? '' : h('span', { class: 'row' }, h('button', { class: 'danger', onclick: async () => { if (confirm('Revoke ' + x.agent_id + '?')) { await api(`/admin/agents/${x.agent_id}/revoke`, { method: 'POST' }); render(); } } }, 'Revoke'))) }], d.agents) : null, 'No agents enrolled yet.');
  } else if (tab === 'users') {
    if (ME.permissions.includes('view_users') || ME.permissions.includes('manage_users')) adminUsers(body, f); else body.append(empty('Administrator role required.', 'Only an administrator can see the user list, and only a super admin can change it.'));
  } else if (tab === 'slack') {
    if (ME.permissions.includes('admin')) body.append(...slackPanels()); else body.append(empty('Administrator role required.', 'Only an administrator can see or change Slack notifications.'));
  } else if (tab === 'pipeline') {
    section(body, () => api('/admin/pipeline'), (d) => h('div', { class: 'pl-wrap' }, h('div', { class: 'grid pl-grid' }, h('div', { class: 'panel' }, h('h3', {}, 'Services'), serviceTable(d), h('p', { class: 'small muted' }, 'Newest event stored: ' + ageAgo(d.lag && d.lag.lag_s))),
      h('div', { class: 'panel' }, h('h3', {}, 'Ingest counters'), d.ingest ? kv(Object.fromEntries(Object.entries(d.ingest).map(([k, v]) => [k, typeof v === 'number' ? v.toLocaleString() : v]))) : h('div', { class: 'muted' }, 'unavailable')), h('div', { class: 'panel' }, h('h3', {}, 'Row counts'), table([{ label: 'Table', key: 't' }, { label: 'Rows', render: (x) => num(x.n) }], d.counts)),
      h('div', { class: 'panel' }, h('h3', {}, 'Dead letters (latest 20)'), d.dead_letters.length ? table([{ label: 'When', render: (x) => ftime(x.received_at) }, { label: 'Reason', key: 'reason' }, { label: 'Agent', key: 'agent_id' }], d.dead_letters) : empty('No dead letters.')))));
  } else {
    const list = h('div', {}); body.append(h('div', { class: 'panel' }, h('div', { class: 'row export-row' }, exportButton('/admin/audit', {})), list));
    section(list, () => api('/admin/audit' + qs({ limit: 100 })), (d) => d.rows.length ? table([{ label: 'When', render: (x) => ftime(x.ts) }, { label: 'User', key: 'user' }, { label: 'Role', key: 'role' }, { label: 'Action', key: 'action' }, { label: 'Resource', key: 'resource' }, { label: 'Detail', key: 'detail' }, { label: 'IP', key: 'ip' }, { label: 'Outcome', render: (x) => h('span', { class: 'badge b-' + (x.outcome === 'ok' ? 'ok' : 'high') }, x.outcome) }], d.rows) : null, 'No audit entries.');
  }
  return out;
}


// ------------------------------------------------------------------ network ports
const VCOL = { risky: 'var(--crit)', review: 'var(--high)', unknown: 'var(--med)', expected: 'var(--c2)', approved: 'var(--c1)', local: 'var(--muted)' };
const VLABEL = { risky: 'Risky – close/restrict', review: 'Review – restrict', unknown: 'Unknown – verify', expected: 'Expected', approved: 'Approved', local: 'Localhost only' };
const vBadge = (v) => h('span', { class: 'badge', title: VLABEL[v] }, v === 'risky' ? h('span', { class: 'b-critical' }, 'risky') : v === 'review' ? h('span', { class: 'b-high' }, 'review') : v === 'unknown' ? h('span', { class: 'b-medium' }, 'unknown') : v === 'expected' ? h('span', { class: 'b-ok' }, 'expected') : v === 'approved' ? h('span', { class: 'b-low' }, 'approved') : h('span', { class: 'b-muted' }, 'local'));
const EXPLAB = { 'all-interfaces': 'All interfaces (0.0.0.0 / ::)', interface: 'Specific interface', localhost: 'Localhost only' };
function ports(f) {
  const out = h('div', {}); const c = { asset: f.asset, demo: f.demo };
  const selF = (name, key, opts) => h('label', {}, name, h('select', { onchange: (e) => setF({ [key]: e.target.value }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[key] || '') === v }, l))));
  out.append(head('Network Ports', 'Listening ports per asset, assessed against recommended exposure. Source: each agent\'s process/network snapshot (TCP + UDP listeners).'),
    toolbar(f, { noRange: true, searchHint: 'host, service, process, port', extra: [selF('Assessment', 'verdict', [['', 'All'], ['risky', 'Risky'], ['review', 'Review'], ['unknown', 'Unknown'], ['expected', 'Expected'], ['approved', 'Approved'], ['local', 'Localhost only']]),
      selF('Exposure', 'exposure', [['', 'All'], ['all-interfaces', 'All interfaces'], ['interface', 'Specific interface'], ['localhost', 'Localhost only']]), selF('Protocol', 'proto', [['', 'Any'], ['tcp', 'TCP'], ['udp', 'UDP']])] }));
  const tab = f.tab || 'open'; const kp = h('div', {}), body = h('div', {});
  const ve = h('div', {}), ex = h('div', {}), pr = h('div', {}), tp = h('div', {}), as = h('div', {});
  kp.className = 'sevenbox'; ve.className = 'mid'; ex.className = 'mid'; tp.className = 'pt-top';
  out.append(kp, h('div', { class: 'pt-wrap' }, h('div', { class: 'grid pt-grid' }, panel('pt.verdict', 'Port assessment', ve), panel('pt.exposure', 'Bind exposure', ex), panel('pt.top', 'Most common open ports', tp))), h('div', { class: 'grid' }, panel('pt.assets', 'Exposure by asset', as)),
    tabsBar(f, [['open', 'Open ports'], ['reference', 'Recommended ports'], ['policy', 'Approved ports policy']]), body);
  const R = { ...c, verdict: f.verdict, exposure: f.exposure, proto: f.proto, q: f.q, port: f.port };
  const openDrawer = (x) => drawer(`${x.port}/${x.proto} on ${x.hostname || x.asset_id}`, async (b) => {
    const reason = h('input', { placeholder: 'Reason (required)', 'aria-label': 'Reason' }); const scope = h('select', { 'aria-label': 'Scope' }, h('option', { value: x.asset_id }, 'This asset only'), h('option', { value: '*' }, 'All assets'));
    put(b, h('div', { class: 'row' }, vBadge(x.verdict), h('b', {}, x.service), demoTag(x)),
      kv({ Asset: h('a', { href: href('assets', { asset: x.asset_id }) }, x.hostname || x.asset_id), Port: `${x.port}/${x.proto.replace(/6$/, '')}`, Identity: x.identity.state === 'process' ? `${x.identity.name} (from the agent's process mapping)` : x.identity.name, 'Bound to': `${(x.bind.addresses || [x.ip]).join(', ') || '*'} — ${x.bind.text}`, 'Socket state': x.socket.label,
        Process: x.processes && x.processes.length ? `${x.processes.join(', ')}${x.pids && x.pids.length ? ' (pid ' + x.pids.join(', ') + ')' : ''}` : 'not collected for this socket', 'Run by account': x.user.note,
        'First / last observed': x.observed.first ? `${ftime(x.observed.first)} / ${ftime(x.observed.last)} — ${x.observed.note}` : x.observed.note, Snapshot: `${ftime(x.ts)} — ${x.snapshot.text}`, Assessment: `${VLABEL[x.verdict]} — rule: ${x.policy.rule}` }),
      h('h4', {}, 'Identity evidence'), h('ul', {}, x.identity.evidence.map((e) => h('li', {}, e))),
      x.identity.next_steps.length ? h('div', {}, h('h4', {}, 'To identify it'), h('ul', {}, x.identity.next_steps.map((e) => h('li', {}, e)))) : null,
      h('h4', {}, 'Why'), h('p', {}, x.why), h('h4', {}, 'Recommendation'), h('p', {}, x.recommendation),
      h('p', { class: 'muted small' }, 'This looks only at what the host is listening on. Firewalls, security groups and NAT are not visible, so check reachability before acting. Ports are never closed automatically.'),
      can('allowlist') && !['approved', 'local'].includes(x.verdict) ? h('div', {}, h('h4', {}, 'Approve this listener'), h('div', { class: 'row' }, scope, reason, h('button', { class: 'primary', onclick: async () => {
        if (!reason.value.trim()) return toast('A reason is required');
        await api('/ports/policy', { method: 'POST', body: { asset_id: scope.value, proto: x.proto.replace(/6$/, ''), port: x.port, reason: reason.value } }); toast('Port approved'); closeDrawer(); render(); } }, 'Approve'))) : null);
  });
  section(kp, () => api('/dashboards/ports' + qs(R)), (d) => {
    const k = d.kpis; const T = (extra) => setF({ ...extra, tab: 'open' });
    if (!k.listeners) { ve.replaceChildren(empty('No listening-port data.')); ex.replaceChildren(empty('')); tp.replaceChildren(empty('')); as.replaceChildren(empty('')); put(body, empty('No listener data yet.', 'Agents report listeners with each process/network snapshot (every ~5 min). Run scripts/load-demo.sh or enable an agent.')); return h('div', {}); }
    ve.replaceChildren(donut(d.verdicts.sort((a, b) => Object.keys(VCOL).indexOf(a.k) - Object.keys(VCOL).indexOf(b.k)).map((x) => ({ ...x, label: VLABEL[x.k] || x.k })), { colorFn: (i) => VCOL[i.k], onClick: (i) => T({ verdict: i.k }), center: { value: num(k.listeners), label: 'listeners' } }));
    ex.replaceChildren(donut(d.exposure.map((x) => ({ ...x, label: EXPLAB[x.k] || x.k })), { colorFn: (i) => ({ 'all-interfaces': 'var(--crit)', interface: 'var(--med)', localhost: 'var(--c2)' }[i.k]), onClick: (i) => T({ exposure: i.k }), pie: true }));
    tp.replaceChildren(barList(d.topPorts, { onClick: (i) => T({ port: i.k.split('/')[0] }) }) || empty('None'));
    as.replaceChildren(table([{ label: 'Asset', render: (x) => h('button', { class: 'lnk', onclick: () => setF({ asset: x.asset_id }) }, x.hostname) }, { label: 'Listeners', key: 'total' }, { label: 'Exposed', key: 'exposed' }, { label: 'Risky', render: (x) => (x.risky ? h('span', { class: 'badge b-critical' }, x.risky) : '0') },
      { label: 'Review', render: (x) => (x.review ? h('span', { class: 'badge b-high' }, x.review) : '0') }, { label: 'Unknown', render: (x) => (x.unknown ? h('span', { class: 'badge b-medium' }, x.unknown) : '0') }, { label: 'Score', key: 'score' }, { label: '', render: (x) => demoTag(x) }], d.assets));
    if (tab === 'open') {
      put(body, panel('pt.table', 'Open ports', d.rows.length ? h('div', {}, table([{ label: 'Assessment', render: (x) => vBadge(x.verdict) }, { label: 'Port', render: (x) => h('span', { class: 'nowrap' }, ent('port', x.port), h('span', { class: 'mono dim' }, '/' + x.proto.replace(/6$/, ''))) }, { label: 'Service', render: (x) => (x.identity.state === 'unidentified' ? h('span', { class: 'muted', title: x.identity.evidence.join(' ') }, 'Unidentified service') : x.identity.state === 'registry_hint' ? h('span', { title: x.identity.hint.text }, x.service, ' ', h('span', { class: 'badge b-muted' }, 'hint')) : x.service) }, { label: 'Process', render: (x) => (x.process ? `${x.process}${x.pid ? ' (' + x.pid + ')' : ''}` : '—') },
        { label: 'Bound to', render: (x) => h('span', { class: 'mono', title: x.bind.text }, (x.bind.addresses || [x.ip || '*']).join(' + ')) }, { label: 'Exposure', render: (x) => h('span', { title: x.bind.text }, { loopback: 'loopback only', wildcard_ipv4: 'all IPv4 interfaces', wildcard_ipv6: 'all IPv6 interfaces', interface: 'one interface' }[x.bind.kind] + (x.bind.dual_stack ? ' (dual stack)' : '') + (x.snapshot.state === 'stale' ? ' · stale snapshot' : '')) }, { label: 'Asset', render: (x) => h('span', {}, ent('host', x.asset_id, x.hostname || x.asset_id), ' ', demoTag(x)) }, { label: 'Recommendation', key: 'recommendation' }], d.rows, { onRow: openDrawer }),
        h('div', { class: 'pager' }, `${num(d.rows.length)} shown${d.truncated ? ' (first 500 — narrow the filters)' : ''} · newest snapshot ${ftime(d.newest)}`)) : empty('No ports match the filters.')));
    } else if (tab === 'reference') {
      const stance = { expected: ['b-ok', 'recommended when role needs it'], sensitive: ['b-high', 'restrict to private network'], avoid: ['b-critical', 'avoid / close'] };
      put(body, panel('pt.reference', 'Recommended ports reference', table([{ label: 'Port', render: (x) => h('span', { class: 'mono' }, `${x.port}/${x.proto === 'both' ? 'tcp+udp' : x.proto}`) }, { label: 'Service', key: 'service' }, { label: 'Guidance', render: (x) => h('span', { class: 'badge ' + stance[x.stance][0] }, stance[x.stance][1]) }, { label: 'Why', key: 'why' }, { label: 'Recommended action', key: 'action' },
        { label: 'Assets listening', render: (x) => (x.hosts ? h('button', { class: 'lnk', onclick: () => setF({ port: String(x.port), tab: 'open', verdict: '', exposure: '' }) }, x.hosts) : '0') }], d.reference)));
    } else {
      const reason = h('input', { placeholder: 'Reason (required)', 'aria-label': 'Reason' }), pn = h('input', { type: 'number', min: 1, max: 65535, placeholder: 'Port', 'aria-label': 'Port' }), pt = h('select', { 'aria-label': 'Protocol' }, ['tcp', 'udp', 'any'].map((x) => h('option', {}, x)));
      const sc = h('select', { 'aria-label': 'Asset' }, h('option', { value: '*' }, 'All assets'), d.assets.map((a) => h('option', { value: a.asset_id }, a.hostname)));
      put(body, panel('pt.policy', 'Approved ports policy', h('div', {}, can('allowlist') ? h('div', { class: 'row' }, sc, pn, pt, reason, h('button', { class: 'primary', onclick: async () => {
        try { await api('/ports/policy', { method: 'POST', body: { asset_id: sc.value, proto: pt.value, port: Number(pn.value), reason: reason.value } }); toast('Port approved'); render(); } catch (e) { toast(e.message); } } }, 'Approve port')) : h('div', { class: 'muted' }, 'Your role cannot edit the policy.'),
        d.policy.length ? table([{ label: 'Scope', render: (x) => (x.asset_id === '*' ? 'All assets' : (d.assets.find((a) => a.asset_id === x.asset_id) || {}).hostname || x.asset_id) }, { label: 'Port', render: (x) => h('span', { class: 'mono' }, `${x.port}/${x.proto}`) }, { label: 'Reason', key: 'reason' }, { label: 'By', key: 'created_by' }, { label: 'When', render: (x) => ftime(x.created_ts) },
          { label: '', render: (x) => (can('allowlist') ? h('button', { onclick: async () => { await api('/ports/policy', { method: 'POST', body: { asset_id: x.asset_id, proto: x.proto, port: x.port, remove: true } }); toast('Removed'); render(); } }, 'Revoke') : null) }], d.policy) : h('div', { class: 'muted' }, 'No ports approved yet. Open a listener from the Open ports tab and choose Approve, or add one here.'))));
    }
    return h('div', { class: 'stats kpis-7' }, stat('Listening ports', k.listeners, { sub: `${k.distinct_ports} distinct · ${k.assets} assets`, tone: 'info', icon: '⇄' }), stat('Exposed', k.exposed, { sub: 'bound beyond localhost', tone: k.exposed ? 'med' : 'ok', icon: '◉', href: href('ports', { ...R, exposure: 'all-interfaces' }) }),
      stat('Risky', k.risky, { sub: 'close or restrict', tone: k.risky ? 'crit' : 'ok', icon: '✖', href: href('ports', { ...R, verdict: 'risky' }) }), stat('Needs review', k.review, { sub: 'sensitive services', tone: k.review ? 'high' : 'ok', icon: '▲', href: href('ports', { ...R, verdict: 'review' }) }),
      stat('No policy stance', k.unknown, { sub: 'not in the port reference or policy', tone: k.unknown ? 'med' : 'ok', icon: '?', href: href('ports', { ...R, verdict: 'unknown' }) }), stat('Approved', k.approved, { sub: 'by policy', tone: 'info', icon: '✓', href: href('ports', { ...R, verdict: 'approved' }) }), stat('Localhost only', k.local_only, { sub: 'not network-reachable', tone: 'ok', icon: '⌂' }));
  });
  return out;
}


// ------------------------------------------------------------------ response actions (request -> approve -> execute manually -> record outcome)
const RA_BADGE = { requested: 'b-high', approved: 'b-low', completed: 'b-ok', rejected: 'b-muted', cancelled: 'b-muted', ...RC.RA_BADGE_EXTRA };
const RA_LABEL = { requested: 'awaiting approval', approved: 'approved · execute manually', completed: 'completed', rejected: 'rejected', cancelled: 'cancelled', ...RC.RA_LABEL_EXTRA };
let RA_CATALOG = null;
async function raCatalog() { if (!RA_CATALOG) RA_CATALOG = (await api('/response/catalog')).catalog; return RA_CATALOG; }
function requestResponse(action, target, ctx, done) {
  raCatalog().then((cat) => {
    const def = cat[action]; const high = def.impact === 'high';
    modal(`Request: ${def.label}`, (b, close) => {
      const reason = h('textarea', { rows: 3, placeholder: 'Why is this needed? Reference the evidence (alert, IOC, user report).', 'aria-label': 'Reason' }); const conf = h('input', { placeholder: `Type ${target} to confirm`, 'aria-label': 'Confirm target', autocomplete: 'off' }); const err = h('div', { class: 'state err', role: 'alert' });
      const go1 = h('button', { class: high ? 'danger' : 'primary', disabled: true }, high ? 'Submit for approval' : 'Record request');
      const check = () => { go1.disabled = conf.value !== target || reason.value.trim().length < 10; }; conf.addEventListener('input', check); reason.addEventListener('input', check);
      go1.addEventListener('click', async () => { go1.disabled = true; err.textContent = ''; try { const r = await api('/response/actions', { method: 'POST', body: { action, target, reason: reason.value, confirm: conf.value, alert_id: ctx.alert_id, asset_id: ctx.asset_id, incident_id: ctx.incident_id } }); toast(`${r.action_id} ${high ? 'submitted for approval' : 'recorded'}`); close(); if (done) done(); refreshStatus(); } catch (e) { err.textContent = e.message; check(); } });
      put(b, kv({ Action: def.label, Target: h('b', { class: 'mono' }, target), Impact: h('span', { class: 'badge ' + (high ? 'b-critical' : 'b-ok') }, def.impact), Context: ctx.incident_id ? `incident ${ctx.incident_id}` : ctx.alert_id ? `alert ${ctx.alert_id}` : (ctx.hostname || '—') }),
        h('p', { class: 'muted' }, def.help), h('div', { class: 'notice' }, high ? 'High impact: a different administrator must approve this before anyone carries it out. KAVACH does not execute actions itself. You or the approver perform it in your own EDR, firewall or identity tooling and then record the outcome here.' : 'Low impact: recorded as approved immediately. KAVACH does not execute it; carry it out in your tooling and record the outcome.'),
        h('label', { class: 'fl' }, 'Reason (required)', reason), h('label', { class: 'fl' }, `Confirm target`, conf), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
    });
  });
}
async function renderResponse(box, a) {
  const cat = await raCatalog().catch(() => null); if (!cat) return box.replaceChildren(h('div', { class: 'muted' }, 'Response catalog unavailable.'));
  const recs = []; // suggested from what the alert actually contains
  if (a.src_ip) recs.push(['block_ip', a.src_ip]); if (a.user && !['root', ''].includes(a.user)) recs.push(['disable_account', a.user]); recs.push(['collect_forensics', a.asset_id]); recs.push(['collect_triage', a.asset_id]); recs.push(['isolate_host', a.asset_id]);
  const sup = can('allowlist') && a.rule_id && O.scopesFor(a).length ? h('div', { class: 'row', style: { marginBottom: '8px' } }, h('button', { type: 'button', class: 'mini-btn', title: O.SUPPRESS_NOTE, onclick: () => suppressDialog(a, () => toast('Suppression recorded')) }, 'Suppress this rule…'), h('span', { class: 'muted small' }, 'for this host, account or source, with an expiry; the event is kept')) : null;
  const draw = async () => {
    let existing = []; try { existing = (await api('/response/actions' + qs({ alert_id: a.alert_id }))).rows; } catch { /* leave empty */ }
    box.replaceChildren(...(sup ? [sup] : []),
      can('respond') ? h('div', {}, h('div', { class: 'muted small' }, 'Suggested from this alert. Requests are recorded and audited; nothing is executed automatically.'), h('div', { class: 'row' }, recs.map(([act, tgt]) => h('button', { class: cat[act].impact === 'high' ? 'danger' : '', title: cat[act].help, onclick: () => requestResponse(act, tgt, { alert_id: a.alert_id, asset_id: a.asset_id, hostname: a.hostname }, draw) }, `${cat[act].label}: ${short(tgt, 28)}`)))) : h('div', { class: 'muted' }, 'Your role cannot request response actions.'),
      existing.length ? table([{ label: 'ID', render: (x) => h('span', { class: 'mono' }, x.action_id) }, { label: 'Action', render: (x) => `${cat[x.action] ? cat[x.action].label : x.action}: ${x.target}` }, { label: 'Status', render: (x) => h('span', { class: 'badge ' + RA_BADGE[x.status] }, RA_LABEL[x.status] || x.status) }, { label: 'By', render: (x) => x.requested_by }], existing, { onRow: () => go('response', {}) }) : h('div', { class: 'muted small' }, 'No response actions recorded for this alert.'));
  };
  draw();
}
function responsePanel(f) {
  const box = h('div', {}); const st = h('select', { 'aria-label': 'Status', onchange: (e) => setF({ status: e.target.value }) }, [['', 'All'], ['requested', 'Awaiting approval'], ['approved', 'Approved · to execute'], ['dispatched', 'Sent to the host'], ['completed', 'Completed'], ['failed', 'Failed'], ['rejected', 'Rejected'], ['cancelled', 'Cancelled']].map(([v, l]) => h('option', { value: v, selected: (f.status || '') === v }, l)));
  const p = panel('se.response', 'Response actions', box, st);
  section(box, () => Promise.all([api('/response/actions' + qs({ status: f.status })), raCatalog()]), ([d, cat]) => {
    const act = (label, cls, fn) => h('button', { class: cls || '', onclick: fn }, label);
    const decide = (x, decision) => modal(decision === 'approve' ? 'Approve response action' : 'Reject response action', (b, close) => {
      const note = h('textarea', { rows: 2, placeholder: decision === 'reject' ? 'Reason for rejecting (required)' : 'Approval note (optional)', 'aria-label': 'Note' }); const err = h('div', { class: 'state err', role: 'alert' });
      put(b, kv({ Action: `${cat[x.action] ? cat[x.action].label : x.action}`, Target: h('b', { class: 'mono' }, x.target), Requester: x.requested_by, Reason: x.reason }), h('div', { class: 'notice' }, decision === 'approve' ? 'Approving authorises the action. It is then carried out manually in your own tooling; KAVACH will not run it.' : 'The requester will see this decision.'), note, err,
        h('div', { class: 'row' }, h('button', { class: decision === 'approve' ? 'primary' : 'danger', onclick: async () => { try { await api(`/response/actions/${x.action_id}/decide`, { method: 'POST', body: { decision, note: note.value } }); toast('Decision recorded'); close(); render(); refreshStatus(); } catch (e) { err.textContent = e.message; } } }, decision === 'approve' ? 'Approve' : 'Reject'), h('button', { onclick: close }, 'Cancel')));
    });
    const complete = (x) => modal('Record outcome', (b, close) => { const note = h('textarea', { rows: 3, placeholder: 'What was done, where and when (e.g. “Blocked at edge firewall rule 4412 at 14:07 UTC”)', 'aria-label': 'Outcome' }); const err = h('div', { class: 'state err', role: 'alert' });
      put(b, kv({ Action: `${cat[x.action] ? cat[x.action].label : x.action}`, Target: h('b', { class: 'mono' }, x.target) }), note, err, h('div', { class: 'row' }, h('button', { class: 'primary', onclick: async () => { try { await api(`/response/actions/${x.action_id}/complete`, { method: 'POST', body: { outcome: note.value } }); toast('Marked completed'); close(); render(); refreshStatus(); } catch (e) { err.textContent = e.message; } } }, 'Mark completed'), h('button', { onclick: close }, 'Cancel'))); });
    const cancel = (x) => modal('Cancel request', (b, close) => put(b, h('p', {}, `Cancel ${x.action_id} (${x.action} ${x.target})?`), h('div', { class: 'row' }, h('button', { class: 'danger', onclick: async () => { try { await api(`/response/actions/${x.action_id}/cancel`, { method: 'POST', body: {} }); toast('Cancelled'); close(); render(); refreshStatus(); } catch (e) { toast(e.message); } } }, 'Cancel request'), h('button', { onclick: close }, 'Keep'))));
    const triageBtns = (x) => { const t = RC.triageButtons(x, ME.permissions, ME.user); return [t.dispatch ? act('Send to host…', 'primary', () => dispatchModal(x, RC_UI)) : null, t.view ? act('Host triage…', '', () => commandModal(x, RC_UI)) : null, t.why ? h('div', { class: 'muted small', style: { whiteSpace: 'normal', maxWidth: '190px' } }, t.why) : null]; };
    return h('div', {}, h('div', { class: 'notice' }, 'KAVACH records authorisation and outcome. Apart from read-only host triage (below, only for hosts with a responder), it does not execute response actions: carry approved actions out in your EDR, firewall or identity provider, then record the outcome. High-impact actions need approval from a different administrator.'),
      d.rows.length ? table([{ label: 'ID', render: (x) => h('span', { class: 'mono' }, x.action_id) }, { label: 'Status', render: (x) => h('span', { class: 'badge ' + RA_BADGE[x.status] }, RA_LABEL[x.status] || x.status) },
        { label: 'Action', render: (x) => h('div', {}, h('b', {}, cat[x.action] ? cat[x.action].label : x.action), h('div', { class: 'mono small' }, x.target), x.impact === 'high' ? h('span', { class: 'badge b-critical' }, 'high impact') : null) },
        { label: 'Context', render: (x) => h('div', {}, x.hostname || '', x.alert_id ? h('div', {}, h('a', { href: '#', onclick: (e) => { e.preventDefault(); alertDrawer(x.alert_id); } }, 'alert ' + short(x.alert_id, 14))) : null) },
        { label: 'Requested', render: (x) => h('div', {}, x.requested_by, h('div', { class: 'muted small' }, ftime(x.created_ts)), h('div', { class: 'small' }, x.reason)) },
        { label: 'Decision / outcome', render: (x) => h('div', { class: 'small' }, x.decided_by ? `${x.status === 'rejected' ? 'Rejected' : x.status === 'cancelled' ? 'Cancelled' : 'Authorised'} by ${x.decided_by}${x.decision_note ? ': ' + x.decision_note : ''}` : 'pending', x.outcome_note ? h('div', {}, `Outcome (${x.completed_by}): ${x.outcome_note}`) : null) },
        { label: '', render: (x) => h('div', { class: 'row' },
          x.status === 'requested' && can('approve_response') && x.requested_by !== ME.user ? [act('Approve', 'primary', () => decide(x, 'approve')), act('Reject', 'danger', () => decide(x, 'reject'))] : null,
          x.status === 'requested' && x.requested_by === ME.user ? h('span', { class: 'muted small' }, 'needs another admin') : null,
          x.status === 'approved' && can('respond') ? act('Record outcome', 'primary', () => complete(x)) : null, triageBtns(x),
          ['requested', 'approved'].includes(x.status) && can('respond') && (x.requested_by === ME.user || ME.permissions.includes('admin')) ? act('Cancel', '', () => cancel(x)) : null) }], d.rows) : empty('No response actions yet.', 'Open an alert and use the Response section to request containment. Every request is audited.'));
  });
  return p;
}


// ------------------------------------------------------------------ Threat Hunting / Discover: guided search builder (or an advanced query), the scope of the search, hits over time, documents
// Everything that defines a search lives in the URL (index, q, range / from / to, asset, demo, cols, order, view), so a reload, the back button, a shared link and a saved search all
// restore the same thing. The hit count, the chart and the table are ONE request (/discover) built from one validated query: the scope bar shows what that request was for.
const qv = (field, type, v) => (type === 'num' || type === 'bool' ? String(v) : `"${String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`);
const addClause = (q, clause) => (q && q.trim() ? `${q.trim()} and ${clause}` : clause);
let DISC_META = null;
const COL_LABEL = { ts: 'Time', hostname: 'Host', severity: 'Severity', level: 'Level', rule_id: 'Rule ID', rule_description: 'Rule description', description: 'Description', user: 'User', src_ip: 'Source IP', dst_ip: 'Destination IP', process: 'Process', family: 'Type', message: 'Message', location: 'Log location', decoder: 'Decoder', source: 'Source' };
const DISC_SYNTAX = [['user:root', 'the user is root'], ['user:"john doe"', 'an exact phrase (use quotes when there are spaces)'], ['rule_id:wazuh-57*', 'wildcard: * stands for anything'], ['severity >= 10', 'a number comparison (> >= < <=) on a number field'], ['rule_groups:(sshd or pam)', 'any one of several values'],
  ['not user:root', 'leave out events where the user is root'], ['user!=root', 'the same as the line above'], ['src_ip:*', 'the field has a value (not empty)'], ['failed password', 'plain words are searched in the message text'], ['(a or b) and not c', 'combine with and / or / not and brackets']];
const colLabel = (meta, index, c) => { const x = meta && meta.indexes[index].fields.find((y) => y.name === c); return COL_LABEL[c] || (x && x.label) || c; };
const hostName = (id) => (typeof HOSTNAME === 'function' ? HOSTNAME(id) : id);

// the executed query with the offending characters marked
function markedQuery(q, mark) {
  if (!mark || !Number.isFinite(mark.pos)) return h('code', { class: 'errq mono' }, q);
  const a = Math.min(mark.pos, q.length), b = Math.min(q.length, a + Math.max(1, mark.len || 1));
  return h('code', { class: 'errq mono' }, q.slice(0, a), a >= q.length ? h('mark', { class: 'err', title: 'The problem is here' }, '⏎') : h('mark', { class: 'err', title: 'The problem is here' }, q.slice(a, b)), q.slice(b));
}
// highlight the matched part of a text cell: exact values entirely, wildcards and plain words where they occur
function highlightCell(text, terms, col) {
  const s = String(text); if (!s) return s;
  const mine = terms.filter((t) => !t.negated && ((t.kind === 'field' && t.field === col && t.op !== 'exists' && typeof t.value === 'string') || (t.kind === 'text' && ['message', 'description', 'rule_description', 'full_log'].includes(col))));
  const spans = [];
  for (const t of mine) {
    const v = String(t.value); if (!v) continue;
    if (t.kind === 'field' && t.op === 'eq') { if (s.toLowerCase() === v.toLowerCase()) spans.push([0, s.length]); continue; }
    const core = v.replace(/^\*+|\*+$/g, ''); if (!core || core.includes('*')) continue;
    if (t.kind === 'field' && t.op === 'wild') { const st = v.startsWith('*'), en = v.endsWith('*'); const ls = s.toLowerCase(); const i = ls.indexOf(core.toLowerCase()); if (i < 0 || (!st && i !== 0) || (!en && i + core.length !== s.length)) continue; spans.push([i, i + core.length]); continue; }
    const ls = s.toLowerCase(), lv = core.toLowerCase(); let at = 0; for (let k = 0; k < 20; k++) { const i = ls.indexOf(lv, at); if (i < 0) break; spans.push([i, i + lv.length]); at = i + lv.length; }
  }
  if (!spans.length) return s;
  spans.sort((a, b) => a[0] - b[0]); const out = []; let pos = 0;
  for (const [a, b] of spans) { if (a < pos) continue; if (a > pos) out.push(s.slice(pos, a)); out.push(h('mark', { class: 'hit' }, s.slice(a, b))); pos = b; }
  if (pos < s.length) out.push(s.slice(pos));
  return out;
}

function discover(f) {
  const out = h('div', {});
  const rawIndex = f.index; const index = rawIndex === 'alerts' ? 'alerts' : 'events'; const q = (f.q || '').trim();
  const c = { index, q, range: f.range, from: f.from, to: f.to, asof: f.asof, asset: f.asset, demo: f.demo };
  DISC_DRAFT = null;
  out.append(head('Threat Hunting', 'Search stored events or alerts. 1. Choose where and when to look. 2. Say what to look for. 3. Press Search, then open a result to see everything about it.'));
  if (rawIndex && rawIndex !== index) out.append(h('div', { class: 'notice' }, `The link asked for the data source '${short(String(rawIndex), 30)}', which does not exist. Showing events instead.`));
  const scopeBar = h('div', { class: 'scope-bar', role: 'status', 'aria-live': 'polite' });
  const errBox_ = h('div', { class: 'hunt-err hidden', role: 'alert' });
  const warnBox = h('div', { class: 'hunt-warn hidden' });
  const card = h('div', { class: 'hunt-card' }, loading());
  out.append(toolbar(f, { search: false, savedFilters: false }), h('div', { class: 'muted small hunt-scope-help' }, 'Time range and asset apply to the whole page: the search, the chart, field values and results.'), scopeBar, card, errBox_, warnBox);
  const side = h('div', { class: 'fields' }), main = h('div', {}); out.append(h('div', { class: 'disc' }, side, main));
  const hist = h('div', {}), tbl = h('div', {}); const noun = index === 'alerts' ? 'alerts' : 'events';
  const caption = (text) => h('div', { class: 'muted small panel-help' }, text);
  main.append(panel('dc.hist', `Matching ${noun} over time`, h('div', {}, caption(`Each bar counts the matching ${noun} in one time slot. Click a bar to narrow the time range to it.`), hist)),
    panel('dc.docs', `Matching ${noun}`, h('div', {}, caption('The log message is a readable version of each record; the stored original is on the event page. Open a result for all details.'), tbl)));
  hist.replaceChildren(loading('Loading the chart…'));
  const meta = DISC_META ? Promise.resolve(DISC_META) : api('/discover/meta').then((m) => { DISC_META = m; return m; });
  let M = null;    // meta once loaded

  // ---- the scope this page is showing: data source, asset, time range, demo data, query (from the API answer once it arrives)
  const drawScope = (scope, total) => {
    const sc = scope || { index, query: q, range: f.from ? 'custom' : (f.range || '24h'), from: f.from, to: f.to, asset: f.asset || null, demo: f.demo || null };
    put(scopeBar, h('span', { class: 'lbl' }, 'Searched'),
      h('span', { class: 'chip', title: 'Data source' }, index === 'alerts' ? 'Alerts' : 'Events'), h('span', { class: 'chip', title: 'Asset' }, sc.asset ? hostName(sc.asset) : 'All assets'), h('span', { class: 'chip', title: 'Time range' }, describeScope(Object.assign({}, sc, { query: '', asset: null, demo: null })).replace(/^All (events|alerts) on all assets, /, '')),
      sc.demo ? h('span', { class: 'chip warn' }, sc.demo === 'hide' ? 'demo data hidden' : 'demo data only') : null,
      h('span', { class: 'chip q', title: 'The search that was run' }, sc.query ? h('code', { class: 'mono' }, short(sc.query, 90)) : 'no query: everything'),
      total !== undefined ? h('b', { class: 'hits-n' }, `${num(total)} matching ${index === 'alerts' ? 'alert' : 'event'}${total === 1 ? '' : 's'}`) : null);
  };
  drawScope();

  // ---- applying a search: check it here first (instant feedback, same wording as the server), then put it in the URL
  const showError = (e, rawQ) => {
    const x = explainError(e); if (!x) { errBox_.className = 'hunt-err hidden'; put(errBox_, ); return; }
    errBox_.className = 'hunt-err';
    put(errBox_, h('div', { class: 'ttl' }, x.title), h('div', {}, x.body), rawQ !== undefined && x.mark ? h('div', { class: 'qline' }, markedQuery(rawQ, x.mark)) : null, x.hint ? h('div', { class: 'muted' }, 'How to fix: ' + x.hint) : null,
      x.suggestion && x.mark && rawQ !== undefined ? h('button', { type: 'button', class: 'mini-btn', onclick: () => { const nq = rawQ.slice(0, x.mark.pos) + x.suggestion + rawQ.slice(x.mark.pos + x.mark.len); setF({ q: nq, offset: '' }); } }, `Use '${x.suggestion}' instead`) : null);
  };
  const apply = (text, fieldMap, aliases, extra) => {
    const r = checkQuery(text, fieldMap, aliases);
    if (!r.ok) { showError(r.error, text); return false; }
    EV.clearDraft(sessionStorage); showError(null); setF({ q: r.normalized, offset: '', asof: '', ...(extra || {}) }); return true;
  };

  meta.then((m) => {
    M = m; const ixm = m.indexes[index]; const fieldMap = Object.fromEntries(ixm.fields.map((x) => [x.name, { type: x.type }])); const aliases = ixm.aliases || {};
    const parsed = queryToConditions(q, fieldMap, aliases);
    const startAdvanced = f.view === 'advanced' || (q && !parsed);
    const st = { conds: parsed ? parsed.conds.map((x) => ({ ...x })) : [], joiner: parsed ? parsed.joiner : 'and', mode: startAdvanced ? 'advanced' : 'builder' };
    if (!st.conds.length && st.mode === 'builder') st.conds.push({ field: index === 'alerts' ? 'rule_id' : 'rule_id', op: 'is', value: '' });
    const fdef = (name) => ixm.fields.find((x) => x.name === name);

    const idxSel = h('select', { 'aria-label': 'Data source', onchange: (e) => setF({ index: e.target.value, q: '', cols: '', offset: '' }) }, Object.entries(m.indexes).map(([k, v]) => h('option', { value: k, selected: k === index }, v.label)));
    const dirty = h('span', { class: 'chip warn hidden', role: 'status' }, 'Not applied yet: press Search');
    const preview = h('div', { class: 'preview', 'aria-live': 'polite' });
    const rowsBox = h('div', { class: 'conds' });
    const refresh = () => {
      const t = st.mode === 'advanced' ? inp.value.trim() : buildQuery(st.conds, st.joiner, fieldMap).text; const chk = checkQuery(t, fieldMap, aliases);
      dirty.classList.toggle('hidden', !chk.ok || chk.normalized === checkQuery(q, fieldMap, aliases).normalized);
      if (st.mode === 'builder') {
        const b = buildQuery(st.conds, st.joiner, fieldMap);
        put(preview, h('span', { class: 'muted' }, 'This search, as a query: '), b.text ? h('code', { class: 'mono' }, b.text) : h('em', { class: 'muted' }, 'nothing yet (add a condition, or press Search to see everything)'),
          ...b.errors.map((e) => h('div', { class: 'cond-err' }, `Condition ${e.index + 1}: ${e.message}`)), b.text && !chk.ok ? h('div', { class: 'cond-err' }, chk.error.message) : null);
      } else if (t && !chk.ok) {
        put(advMsg, h('div', { class: 'cond-err' }, chk.error.message), chk.error.hint ? h('div', { class: 'muted' }, 'How to fix: ' + chk.error.hint) : null, h('div', { class: 'qline' }, markedQuery(t, explainError(chk.error).mark)));
      } else put(advMsg, ...(chk.ok ? chk.warnings.map((w) => h('div', { class: 'cond-warn' }, w.message)) : []));
    };

    // ---- builder rows
    const valuesFor = async (name, list) => { try { const d = await api('/discover/field' + qs({ index, field: name, q: '', range: f.range, from: f.from, to: f.to, asset: f.asset, demo: f.demo })); list.replaceChildren(...d.top.map((v) => h('option', { value: v.k }))); } catch { /* suggestions are optional */ } };
    const drawRows = (focusLast) => {
      rowsBox.replaceChildren(...st.conds.map((cd, i) => {
        const def = fdef(cd.field) || { type: 'str' }; const ops = operatorsFor(def.type); if (!ops.find((o) => o.id === cd.op)) cd.op = ops[0].id; const op = ops.find((o) => o.id === cd.op);
        const list = h('datalist', { id: `dl-${i}` }); if (cd.field && op.needsValue && def.type !== 'num') valuesFor(cd.field, list);
        const fsel = h('select', { 'aria-label': `Condition ${i + 1}: field`, onchange: (e) => { cd.field = e.target.value; cd.op = defaultOperator((fdef(cd.field) || {}).type); cd.value = ''; drawRows(); refresh(); } },
          h('option', { value: '' }, 'Choose a field…'), ixm.fields.map((x) => h('option', { value: x.name, selected: x.name === cd.field }, `${x.label} (${x.name})`)));
        const osel = h('select', { 'aria-label': `Condition ${i + 1}: operator`, onchange: (e) => { cd.op = e.target.value; drawRows(); refresh(); } }, ops.map((o) => h('option', { value: o.id, selected: o.id === cd.op }, o.label)));
        const val = op.needsValue ? h('input', { type: def.type === 'num' ? 'number' : 'text', value: cd.value || '', list: `dl-${i}`, 'aria-label': `Condition ${i + 1}: value`, placeholder: (fdef(cd.field) || {}).example ? `e.g. ${(fdef(cd.field) || {}).example}` : 'value', autocomplete: 'off', oninput: (e) => { cd.value = e.target.value; refresh(); }, onkeydown: (e) => { if (e.key === 'Enter') { e.preventDefault(); runBuilder(); } } }) : h('span', { class: 'muted small' }, '(no value needed)');
        const help = cd.field && fdef(cd.field) ? h('div', { class: 'cond-help' }, `${fdef(cd.field).help}`) : null;
        if (focusLast && i === st.conds.length - 1) setTimeout(() => (val.focus ? val.focus() : fsel.focus()), 0);
        return h('div', { class: 'cond' }, h('div', { class: 'cond-row' }, h('span', { class: 'cond-n' }, st.conds.length > 1 ? (i === 0 ? 'Where' : st.joiner === 'or' ? 'or' : 'and') : 'Where'), fsel, osel, val, list,
          h('button', { type: 'button', class: 'mini-btn', 'aria-label': `Remove condition ${i + 1}`, title: 'Remove this condition', onclick: () => { st.conds.splice(i, 1); if (!st.conds.length) st.conds.push({ field: '', op: 'is', value: '' }); drawRows(); refresh(); } }, '✕')), help);
      }), h('div', { class: 'row', style: { marginTop: '6px' } }, h('button', { type: 'button', onclick: () => { st.conds.push({ field: '', op: 'is', value: '' }); drawRows(true); refresh(); } }, '＋ Add condition'),
        st.conds.length > 1 ? h('label', { class: 'inline' }, 'Match ', h('select', { 'aria-label': 'Match all or any condition', onchange: (e) => { st.joiner = e.target.value; drawRows(); refresh(); } }, [['and', 'ALL of the conditions'], ['or', 'ANY of the conditions']].map(([v, l]) => h('option', { value: v, selected: st.joiner === v }, l)))) : null));
    };
    const runBuilder = () => { const b = buildQuery(st.conds, st.joiner, fieldMap); if (b.errors.length) { showError({ code: 'bad_value', message: b.errors[0].message, hint: 'Fix the condition marked in the list, then search again.' }); return; } apply(b.text, fieldMap, aliases); };
    const starter = (s) => { st.conds = s.conds.map((x) => ({ ...x })); st.joiner = s.joiner; st.mode = 'builder'; drawAll(); const need = s.conds.some((x) => x.value === ''); if (!need) runBuilder(); else { const i = st.conds.findIndex((x) => x.value === ''); const el = rowsBox.querySelectorAll('.cond')[i] && rowsBox.querySelectorAll('.cond')[i].querySelector('input'); if (el) el.focus(); } };

    // ---- advanced query box (with the old field / value suggestions)
    const inp = h('input', { class: 'qinput mono', value: q, spellcheck: 'false', autocomplete: 'off', 'aria-label': 'Advanced query', placeholder: index === 'events' ? 'rule_id:wazuh-5760 and not user:root' : 'level >= 10 and mitre_ids:T1110* and hostname:web-*', oninput: () => { refresh(); } });
    const advMsg = h('div', { class: 'adv-msg' }); const sug = h('ul', { class: 'sugg hidden', role: 'listbox' });
    inp.addEventListener('keydown', (e) => { if (e.key === 'Escape') sug.className = 'sugg hidden'; if (e.key === 'Tab' && !sug.classList.contains('hidden') && sug.firstChild) { e.preventDefault(); sug.firstChild.firstChild.click(); } if (e.key === 'Enter') { e.preventDefault(); apply(inp.value.trim(), fieldMap, aliases); } });
    let sugTimer = null;
    inp.addEventListener('input', () => { clearTimeout(sugTimer); sugTimer = setTimeout(async () => {
      const mm = /(?:^|[\s(])([a-z_]*)(:?)([^\s():"]*)$/i.exec(inp.value.slice(0, inp.selectionStart)); if (!mm) { sug.className = 'sugg hidden'; return; }
      const fields = ixm.fields; let items = [];
      if (!mm[2]) { if (!mm[1]) { sug.className = 'sugg hidden'; return; } items = fields.filter((x) => x.name.startsWith(mm[1].toLowerCase()) && x.name !== mm[1]).slice(0, 8).map((x) => [x.name, x.name + ':', x.label]); }
      else if (fields.find((x) => x.name === mm[1])) { try { const d = await api('/discover/field' + qs({ index, field: mm[1], q: '', range: f.range, from: f.from, to: f.to, asset: f.asset, demo: f.demo })); items = d.top.filter((v) => String(v.k).toLowerCase().startsWith(mm[3].toLowerCase())).slice(0, 8).map((v) => [v.k, mm[1] + ':' + qv(mm[1], d.type, v.k) + ' ', num(v.n)]); } catch { /* suggestions are optional */ } }
      sug.replaceChildren(...items.map(([label, ins, sub]) => h('li', {}, h('button', { type: 'button', onclick: () => { const pos = inp.selectionStart; const before = inp.value.slice(0, pos).replace(/([a-z_]*:?[^\s():"]*)$/i, ''); inp.value = before + ins + inp.value.slice(pos); inp.focus(); sug.className = 'sugg hidden'; refresh(); } }, h('span', {}, label), h('span', { class: 'dim small' }, sub)))));
      sug.className = 'sugg' + (items.length ? '' : ' hidden');
    }, 180); });

    // ---- the card
    const tabBtn = (id, label) => h('button', { type: 'button', role: 'tab', id: 'tab-' + id, 'aria-selected': String(st.mode === id), 'aria-controls': 'pane-' + id, tabindex: st.mode === id ? '0' : '-1', class: 'hunt-tab', onclick: () => { if (id === 'builder' && st.mode === 'advanced') { const t = queryToConditions(inp.value.trim(), fieldMap, aliases); if (!t) { showError({ code: 'adv_only', message: 'This query uses syntax the builder cannot show (brackets, mixed and / or, or plain-text words).', hint: 'Keep using Advanced query, or simplify the query.' }); return; } st.conds = t.conds.length ? t.conds : [{ field: '', op: 'is', value: '' }]; st.joiner = t.joiner; showError(null); } else if (id === 'advanced' && st.mode === 'builder') { inp.value = buildQuery(st.conds, st.joiner, fieldMap).text; } st.mode = id; drawAll(); const t = card.querySelector('[role=tab][aria-selected=true]'); if (t) t.focus(); },
      onkeydown: (e) => { if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') { const o = card.querySelector('[role=tab][aria-selected=false]'); if (o) { o.click(); } } } }, label);
    const drawAll = () => {
      const builderPane = h('div', { id: 'pane-builder', role: 'tabpanel', 'aria-labelledby': 'tab-builder', class: st.mode === 'builder' ? '' : 'hidden' },
        // ready-made searches: open on an empty search, folded once one is running so the results stay near the top
        h('details', { class: 'starters-box', open: !q }, h('summary', { class: 'starters-head' }, q ? 'Ready-made searches' : 'Not sure where to start? Try one of these:'),
          h('div', { class: 'starters' }, STARTERS[index].map((s) => h('button', { type: 'button', class: 'starter', title: s.text, onclick: () => starter(s) }, h('b', {}, s.title), h('span', { class: 'small muted' }, s.text))))),
        h('div', { class: 'muted small hunt-cond-help' }, 'Each condition reads: field, comparison, value. Results change only when you press Search.'), rowsBox, preview);
      const advPane = h('div', { id: 'pane-advanced', role: 'tabpanel', 'aria-labelledby': 'tab-advanced', class: st.mode === 'advanced' ? '' : 'hidden' },
        h('div', { class: 'qwrap' }, inp, sug), advMsg, h('div', { class: 'muted small', style: { marginTop: '4px' } }, 'Press Enter to search. Examples: ', h('code', { class: 'mono' }, 'user:root'), ', ', h('code', { class: 'mono' }, 'severity >= 10 and hostname:web-*'), ', ', h('code', { class: 'mono' }, 'not src_ip:*'), '. Click "Help" for every field and operator.'));
      card.replaceChildren(
        h('div', { class: 'hunt-top' }, h('div', { class: 'hunt-tabs', role: 'tablist', 'aria-label': 'How to write the search' }, tabBtn('builder', 'Build a search'), tabBtn('advanced', 'Advanced query')), h('label', { class: 'inline' }, 'Search in ', idxSel)),
        builderPane, advPane,
        h('div', { class: 'row hunt-actions' }, h('button', { type: 'button', class: 'primary', onclick: () => (st.mode === 'advanced' ? apply(inp.value.trim(), fieldMap, aliases) : runBuilder()) }, icon('search'), 'Search'),
          h('button', { type: 'button', onclick: () => { EV.clearDraft(sessionStorage); DISC_DRAFT = null; showError(null); setF({ q: '', cols: '', offset: '', asof: '' }); } }, 'Clear'), dirty,
          h('span', { class: 'grow' }), h('button', { type: 'button', onclick: () => helpModal(m, index) }, '? Help: fields and operators'), savedBar()));
      drawRows(); refresh();
    };
    // conditions edited but not searched yet are kept while a result is open
    DISC_DRAFT = () => ({ index, q, mode: st.mode, joiner: st.joiner, conds: st.conds, text: inp.value });
    const draft = EV.takeDraft(sessionStorage, index, q);
    if (draft) { st.mode = draft.mode; st.joiner = draft.joiner; if (draft.conds.length) st.conds = draft.conds; inp.value = draft.text; }
    // saved searches: the whole scope (data source, query, time range, asset, demo setting, columns), restored by name
    function savedBar() {
      const box = h('span', { class: 'row' });
      const load = async () => {
        try {
          const { rows } = await api('/filters' + qs({ page: 'discover' }));
          const sel = h('select', { 'aria-label': 'Saved searches', onchange: (e) => { const r = rows.find((x) => x.filter_id === e.target.value); if (!r) return; const rs = restoreSearch(r.query); go('discover', { ...rs, offset: '' }); toast(`Restored “${r.name}”`); } },
            h('option', { value: '' }, rows.length ? 'Saved searches…' : 'No saved searches'), rows.map((r) => h('option', { value: r.filter_id }, r.name)));
          const del = h('button', { type: 'button', title: 'Delete the selected saved search', disabled: rows.length ? null : true, onclick: () => { const r = rows.find((x) => x.filter_id === sel.value); if (!r) { toast('Choose a saved search first'); return; } modal('Delete saved search', (b, close) => put(b, h('p', {}, `Delete “${r.name}”? This cannot be undone.`), h('div', { class: 'row' }, h('button', { class: 'primary', onclick: async () => { await api('/filters', { method: 'POST', body: { page: 'discover', name: r.name, query: r.query, filter_id: r.filter_id, remove: true } }); close(); toast('Saved search deleted'); load(); } }, 'Delete'), h('button', { onclick: close }, 'Cancel')))); } }, 'Delete');
          box.replaceChildren(sel, h('button', { type: 'button', title: 'Save this search so you can reopen it later', onclick: () => saveModal(load) }, 'Save search'), del);
        } catch { box.replaceChildren(); /* optional feature */ }
      };
      load(); return box;
    }
    const saveModal = (reload) => modal('Save this search', (b, close) => {
      const cur_ = cur().f; const name = h('input', { type: 'text', maxlength: '60', 'aria-label': 'Name for this search', placeholder: 'e.g. Failed ssh logins, not root', value: searchLabel(cur_).slice(0, 60) });
      put(b, h('p', { class: 'muted' }, 'Saves the data source, the query, the time range, the asset and the demo-data setting of the search you are looking at (not unapplied edits). Opening it later restores all of them.'),
        h('div', { class: 'kvs' }, kv({ 'Data source': cur_.index === 'alerts' ? 'Alerts' : 'Events', Query: cur_.q || '(everything)', 'Time range': cur_.from ? `${cur_.from} → ${cur_.to || 'now'}` : (cur_.range || '24h'), Asset: cur_.asset ? hostName(cur_.asset) : 'All assets' })),
        h('label', {}, 'Name', name), h('div', { class: 'row', style: { marginTop: '8px' } }, h('button', { class: 'primary', onclick: async () => { const n = name.value.trim(); if (!n) { name.focus(); return; } await api('/filters', { method: 'POST', body: { page: 'discover', name: n, query: serializeSearch(cur_) } }); close(); toast('Search saved'); reload(); } }, 'Save'), h('button', { onclick: close }, 'Cancel')));
    });
    drawAll();

    // ---- field browser (left): human names, what each field means, top values, add / remove columns
    const fields = ixm.fields; const defs = ixm.defaults; const cols = (f.cols || '').split(',').filter(Boolean); const shown = cols.length ? cols : defs;
    const setCols = (arr) => setF({ cols: arr.join(','), offset: '' });
    const filt = h('input', { type: 'search', placeholder: 'Search field names', 'aria-label': 'Search field names' }); const listBox = h('div', {});
    const draw = () => {
      const ft = filt.value.toLowerCase();
      const mk = (fl) => {
        const open = h('div', { class: 'fopen hidden' }); let loaded = false;
        const row = h('div', { class: 'frow' }, h('button', { type: 'button', class: 'lnk fname', 'aria-expanded': 'false', title: fl.help, onclick: async (e) => {
          open.classList.toggle('hidden'); e.currentTarget.setAttribute('aria-expanded', String(!open.classList.contains('hidden'))); if (loaded) return; loaded = true; open.replaceChildren(loading());
          try {
            const d = await api('/discover/field' + qs({ ...c, field: fl.name })); const mx = Math.max(...d.top.map((x) => Number(x.n)), 1);
            open.replaceChildren(h('div', { class: 'small dim' }, fl.help), h('div', { class: 'small dim' }, `Present in ${d.total ? Math.round((100 * d.present) / d.total) : 0}% of the ${num(d.total)} results. Top values:`), ...(d.top.length ? d.top.map((v) => {
              const bar = h('i', {}); bar.style.width = (100 * Number(v.n)) / mx + '%';
              return h('div', { class: 'fval' }, h('button', { type: 'button', class: 'lnk', title: 'Add: only results with this value', onclick: () => setF({ q: addClause(q, `${fl.name}:${qv(fl.name, fl.type, v.k)}`), offset: '' }) }, short(String(v.k), 28)), h('span', { class: 'mono small' }, num(v.n)), h('span', { class: 'fb' }, bar), h('button', { type: 'button', class: 'mini', title: 'Exclude this value', 'aria-label': `Exclude ${v.k}`, onclick: () => setF({ q: addClause(q, `not ${fl.name}:${qv(fl.name, fl.type, v.k)}`), offset: '' }) }, '−'));
            }) : [h('div', { class: 'dim small' }, 'No values in these results.')]));
          } catch (e) { open.replaceChildren(errBox(e)); }
        } }, fl.label, h('span', { class: 'dim small mono' }, ' ' + fl.name)),
        ixm.columns.includes(fl.name) ? h('button', { type: 'button', class: 'mini', 'aria-label': (shown.includes(fl.name) ? 'Remove column ' : 'Add column ') + fl.label, title: shown.includes(fl.name) ? 'Remove column' : 'Add column', onclick: () => setCols(shown.includes(fl.name) ? shown.filter((x) => x !== fl.name) : [...shown, fl.name]) }, shown.includes(fl.name) ? '✓' : '+') : null);
        return h('div', {}, row, open);
      };
      const nm = (x) => (x.name + ' ' + x.label).toLowerCase().includes(ft); const sel = fields.filter((x) => shown.includes(x.name) && nm(x)); const rest = fields.filter((x) => !shown.includes(x.name) && nm(x));
      listBox.replaceChildren(h('div', { class: 'fhead' }, 'Shown as columns'), ...sel.map(mk), h('div', { class: 'fhead' }, 'Other fields'), ...rest.map(mk));
    };
    filt.addEventListener('input', draw); draw();
    // on narrow screens the field list is folded away so that results are not pushed far down the page
    const toggle = h('button', { type: 'button', class: 'fields-toggle', 'aria-expanded': 'false', onclick: (e) => { const open = side.classList.toggle('open'); e.currentTarget.setAttribute('aria-expanded', String(open)); } }, 'Fields and columns');
    side.replaceChildren(toggle, h('div', { class: 'fields-body' }, h('div', { class: 'fields-title' }, h('b', {}, 'Fields and columns'), h('div', { class: 'muted small' }, 'Click a field name to see its most common values and filter on them. + adds it as a column.')), h('div', { class: 'fsearch' }, filt), listBox));
  }).catch(() => { card.replaceChildren(errBox(new Error('the search builder could not load (field list unavailable)'), () => location.reload())); side.replaceChildren(); });

  // ---- results: ONE request; hit count, chart and table all come from it
  const load = () => api('/discover' + qs({ ...c, cols: f.cols, limit: f.limit || 50, offset: f.offset, order: f.order })).then((d) => { warnBox.className = 'hunt-warn hidden'; noteWindow(d.scope && d.scope.to); return d; }, (e) => {
    if (e.status === 400) { showError(e, q); drawScope(); return { rows: [], columns: [], total: 0, limit: 50, offset: 0, histogram: [], _bad: true }; } throw e; });
  const loadShown = () => load().then((d) => { setTimeout(restorePosition, 0); return d; }, (e) => { hist.replaceChildren(empty('The chart could not be loaded.', 'The search did not finish: see the message in the results below.')); throw e; });
  section(tbl, loadShown, (d) => {
    if (!d._bad) { errBox_.className = 'hunt-err hidden'; drawScope(d.scope, d.total); }
    const ws = (d.warnings || []); warnBox.className = 'hunt-warn' + (ws.length || (d.consistency && !d.consistency.ok) ? '' : ' hidden');
    put(warnBox, ...ws.map((w) => h('div', { class: 'cond-warn' }, w.message)), d.consistency && !d.consistency.ok ? h('div', { class: 'cond-warn' }, `The chart adds up to ${num(d.consistency.histogram_total)} but the hit count is ${num(d.consistency.total)}. New events may have arrived while loading, or the database stopped reading at a safety limit, so the numbers may be incomplete. `, h('button', { type: 'button', class: 'lnk', onclick: () => REFRESH.forEach((x) => x.run()) }, 'Refresh')) : null);
    const bucketN = d.bucket || (d.range && d.range.bucket) || 3600;
    hist.replaceChildren(d._bad ? empty('Fix the search to see the chart.', 'The message above says what to change.') : (d.histogram.some((x) => Number(x.n)) ? timeBars(d.histogram, { bucket: bucketN, onSelect: timeSel(f), yLabel: `${index === 'alerts' ? 'Alerts' : 'Events'} per ${d.bucket_label || 'time slot'}`, noun: index === 'alerts' ? 'alert' : 'event' }) : empty(`No matching ${noun} in this time range.`, 'Widen the time range or loosen the search.')));
    const terms = (d.scope && d.scope.terms) || []; const matched = (d.scope && d.scope.matched_fields) || [];
    if (!d.rows.length) return noResults(d);
    const rows = EV.displayRows(index, d.rows);
    const vis = visibleColumns(EV.displayColumns(index, d.columns), rows, matched.includes('full_log') ? [...matched, EV.LOG_COLUMN] : matched); const lab = (k) => (k === 'message' || k === EV.LOG_COLUMN ? 'Log message' : colLabel(DISC_META, index, k));
    const isLog = (k) => k === 'message' || k === EV.LOG_COLUMN;
    // plain words search every stored text of a record: when the words are in none of the values this row shows, say that the match is elsewhere in the record
    const hiddenMatch = (x) => { const seen = [x.readable && x.readable.text, ...d.columns.filter((k) => k !== 'message' && k !== 'full_log').map((k) => x[k])].join(' \u0000 ').toLowerCase(); return terms.some((t) => !t.negated && (t.kind === 'text' || (['eq', 'wild'].includes(t.op) && (t.field === 'message' || t.field === 'full_log'))) && !seen.includes(String(t.value).replace(/\*/g, '').toLowerCase())); };
    const fmt = (k, x) => {
      const v = x[k];
      if (k === 'ts') return h('span', { class: 'nowrap' }, ftime(v));
      if (isLog(k)) return eventLink(index, x._id, h('span', { title: String(v || '').slice(0, 600) }, messageDom(x, v ? highlightCell(String(v), terms, k === EV.LOG_COLUMN ? 'full_log' : k) : null, 'msg'), hiddenMatch(x) ? h('span', { class: 'muted small' }, ' · your search matched elsewhere in the stored record') : null), { class: 'ev-msg-link' });
      if ((k === 'severity' || k === 'level') && Number(v)) return levelBadge(Number(v));
      if (k === 'severity' && !Number(v)) return h('span', { class: 'dim' }, '0');
      const none = () => h('span', { class: 'dim', title: 'Not recorded' }, '—');
      if (['src_ip', 'dst_ip'].includes(k)) return v ? ent('ip', v) : none();
      if (k === 'user') return v ? ent('user', v) : none();
      if (k === 'rule_id') return v ? ent('rule', v) : none();
      if (Array.isArray(v)) return v.join(', ');
      if (v === '' || v === null || v === undefined) return h('span', { class: 'dim', title: 'Not recorded' }, '—');
      const inner = highlightCell(String(v), terms, k); return ['message', 'description', 'rule_description', 'full_log'].includes(k) ? h('span', { class: 'msg', title: String(v).slice(0, 600) }, inner) : h('span', { title: String(v).slice(0, 200) }, inner);
    };
    const hit = (k) => matched.includes(k);
    const LONG = ['message', 'description', 'rule_description', 'full_log', EV.LOG_COLUMN];
    // what must stay a column, and what moves into the message cell first when space runs out
    const flexKey = vis.shown.find(isLog) || vis.shown.find((k) => LONG.includes(k)) || vis.shown[vis.shown.length - 1];
    const prioOf = (k, i) => (k === 'hostname' ? 1 : k === 'description' ? 2 : hit(k) ? 3 : 10 + i);
    const colDefs = vis.shown.map((k, i) => ({ ...fit(k, { flex: k === flexKey, keep: k === 'ts' || k === 'severity' || k === 'level', prio: prioOf(k, i) }), cls: k === flexKey ? 'fit-flex' : 'fitcol', label: (hit(k) ? '● ' : '') + lab(k), sort: k === 'ts' ? 'ts' : undefined, render: (x) => h('span', { class: hit(k) && x[k] !== '' && x[k] !== undefined ? 'cell-hit' : '' }, fmt(k, x)) }));
    colDefs.push({ key: '_open', w: 76, keep: true, label: '', cls: 'c-act', render: (x) => eventLink(index, x._id, 'Open', { class: 'btn mini-btn', 'aria-label': `Open this ${index === 'alerts' ? 'alert' : 'event'}` }) });
    const damaged = d.rows.filter((x) => x.readable && x.readable.warnings.length).length;
    return h('div', {}, damaged ? h('div', { class: 'cond-warn' }, `${num(damaged)} result${damaged === 1 ? '' : 's'} on this page ${damaged === 1 ? 'has' : 'have'} a record that is incomplete or cannot be shown as text. Open ${damaged === 1 ? 'it' : 'them'} to see what is stored.`) : null,
      h('div', { class: 'res-head' }, h('b', { class: 'res-scope' }, EV.resultSummary(d.total, d.offset, d.rows.length, index, f.order)), h('span', { class: 'muted small' }, describeScope(d.scope, hostName)), matched.length ? h('span', { class: 'muted small' }, '● highlighted columns are the ones your search matched on') : null,
      vis.hidden.length ? h('span', { class: 'muted small', title: vis.hidden.map(lab).join(', ') }, `${vis.hidden.length} empty column${vis.hidden.length === 1 ? '' : 's'} hidden (${vis.hidden.slice(0, 4).map(lab).join(', ')}${vis.hidden.length > 4 ? '…' : ''})`) : null, h('span', { class: 'grow' }), exportButton('/discover', { ...c, cols: f.cols, order: f.order })),
      fitTable(colDefs, rows, { cls: 'docs', onRow: (x) => openEvent(index, x._id), sort: { col: 'ts', dir: f.order || 'desc' }, onSort: () => setF({ order: f.order === 'asc' ? 'desc' : 'asc' }) }),
      pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }), (n) => setF({ limit: String(n), offset: '' })));
  }, undefined, `Searching ${noun}…`);
  // nothing matched: say what was searched and offer the next sensible step as a button
  function noResults(d) {
    if (d._bad) return empty('The search could not be run.', 'See the message above. Click "Help" for the syntax.');
    const acts = []; const days = { '15m': 1, '1h': 1, '6h': 1, '24h': 1 };
    if (f.asset) acts.push(['Search all assets', () => setF({ asset: '', offset: '' })]);
    if (!f.from && days[f.range || '24h']) acts.push(['Look back 7 days', () => setF({ range: '7d', offset: '', asof: '' })]); else if (!f.from && (f.range || '24h') === '7d') acts.push(['Look back 30 days', () => setF({ range: '30d', offset: '', asof: '' })]);
    if (f.from) acts.push(['Use a preset time range', () => setF({ from: '', to: '', range: '7d', offset: '' })]);
    if (f.demo === 'hide') acts.push(['Include demo data', () => setF({ demo: '', offset: '' })]);
    const parts = q.split(/\s+and\s+/i); if (parts.length > 1) acts.push(['Remove the last condition', () => setF({ q: parts.slice(0, -1).join(' and '), offset: '' })]);
    if (q) acts.push(['Clear the search', () => setF({ q: '', offset: '' })]);
    if (d.total > 0) return h('div', { class: 'state hunt-empty' }, h('div', {}, 'This page is past the end of the results.'), h('button', { type: 'button', onclick: () => setF({ offset: '' }) }, 'Go to the first page'));
    return h('div', { class: 'state hunt-empty' }, h('div', {}, `No ${noun} match this search.`), h('div', { class: 'muted' }, describeScope(d.scope, hostName) + '.'), /\bnot\b/i.test(q) ? h('div', { class: 'muted small' }, 'Tip: “not field:value” also removes nothing for events that have no value in that field, so an empty result is not caused by it.') : null,
      acts.length ? h('div', { class: 'row', style: { justifyContent: 'center', marginTop: '8px' } }, acts.map(([l, fn]) => h('button', { type: 'button', onclick: fn }, l))) : null);
  }
  return out;
}
// the help panel: how to search in plain words, every field of the chosen data source, every operator
function helpModal(meta, index) {
  const ixm = meta.indexes[index];
  modal('Help: how to search', (b) => put(b,
    h('h4', {}, 'The idea'), h('p', {}, 'A search is a list of conditions. Each one says: this field, is / is not / contains / is at least, this value. Use "Build a search" and pick from the lists, or type the same thing in "Advanced query". The time range, the asset and the data source (events or alerts) above the results apply to every search.'),
    h('h4', {}, 'Things worth knowing'), h('ul', {}, [
      h('li', {}, 'Upper and lower case do not matter.'), h('li', {}, [h('b', {}, '“is not”'), ' also keeps events that have NO value in that field. “user is not root” includes events with no user at all. Add “user has any value” to require one.']),
      h('li', {}, 'Quote a phrase that has spaces: user:"john doe". A quoted value is an exact match; * only works unquoted.'), h('li', {}, 'Events use the field severity, alerts use level. Both go from 0 to 15 (7-9 medium, 10-12 high, 13-15 critical).'),
      h('li', {}, 'Plain words with no field name are searched in everything stored as text for a record: message, raw record, structured data, rule description, host, user, process and IP addresses. Words added by a summary (such as “Log record” or “result”) are not stored, so search for the values themselves.')]),
    h('h4', {}, 'Examples (click to try)'), table([{ label: 'Query', render: (x) => h('button', { type: 'button', class: 'lnk mono', onclick: () => { document.querySelector('.modal-back .modal [aria-label=Close]').click(); setF({ q: x[0], view: 'advanced', offset: '' }); } }, x[0]) }, { label: 'Means', render: (x) => x[1] }], DISC_SYNTAX),
    h('h4', {}, `Fields you can search (${index === 'alerts' ? 'alerts' : 'events'})`), table([{ label: 'Field', render: (x) => h('span', {}, h('b', {}, x.label), h('div', { class: 'mono small muted' }, x.name)) }, { label: 'Type', render: (x) => ({ str: 'text', num: 'number', arr: 'list of text', bool: 'true / false' }[x.type]) }, { label: 'What it is', render: (x) => x.help }, { label: 'Example', render: (x) => h('code', { class: 'mono' }, x.example ? (x.type === 'num' ? `${x.name} >= ${x.example}` : `${x.name}:${/[\s:]/.test(x.example) ? `"${x.example}"` : x.example}`) : '') }], ixm.fields),
    h('h4', {}, 'Operators'), table([{ label: 'Field type', key: 'a' }, { label: 'You can say', key: 'b' }], [{ a: 'Text', b: operatorsFor('str').map((o) => o.label).join(' · ') }, { a: 'Number', b: operatorsFor('num').map((o) => o.label).join(' · ') }, { a: 'List of text', b: operatorsFor('arr').map((o) => o.label).join(' · ') }, { a: 'True / false', b: 'is true · is false' }]),
    h('p', { class: 'muted small' }, `Limits: a query can be ${meta.limits.max_query_length} characters and ${meta.limits.max_conditions} conditions long; a page shows up to ${meta.limits.max_rows} rows. Searches only ever read data: values are sent to the database as parameters, never as SQL.`)));
}

// ------------------------------------------------------------------ MITRE ATT&CK (Wazuh "MITRE ATT&CK" module)
function mitre(f) {
  const out = h('div', {}); const c = { range: f.range, from: f.from, to: f.to, asset: f.asset, demo: f.demo };
  const mtab = ATT.tabOf(f);
  out.append(head('MITRE ATT&CK', 'Observed attacker behaviour classified with ATT&CK, what this platform can detect, and what it cannot map.'), toolbar(f, { search: false }), tabsBar({ ...f, tab: mtab, technique: '', state: '', tactic: '' }, ATT.TABS));
  if (mtab !== 'overview') { out.append(attackView(f, { setF, href })); return out; }
  out.append(h('p', { class: 'muted small' }, 'Alerts only, by the tactics and techniques their rules name. Techniques adds incidents, anomalies and response activity, with the reason for each mapping. ', ATT.NOT_PROOF));
  const kp = h('div', {}), t1 = h('div', {}), t2 = h('div', {}), t3 = h('div', {}), mx = h('div', {}), tb = h('div', {});
  out.append(kp, h('div', { class: 'grid g21' }, panel('mi.trend', 'Tactics over time', t1), panel('mi.tactics', 'Alerts by tactic', t2)), panel('mi.hosts', 'Hosts with most mapped alerts', t3), panel('mi.matrix', 'ATT&CK matrix (techniques seen)', mx), panel('mi.table', 'Techniques', tb));
  section(kp, () => api('/mitre' + qs(c)), (d) => {
    t1.replaceChildren(lineChart(d.trend, { bucket: d.range.bucket, onSelect: timeSel(f) }) || empty('No ATT&CK-mapped alerts in this range.'));
    t2.replaceChildren(donut(d.tactics, { onClick: (i) => go('discover', { index: 'alerts', q: `mitre_tactics:"${i.k}"`, range: f.range }), center: { value: String(d.tactics.length), label: 'tactics' } }) || empty('None'));
    t3.replaceChildren(barList(d.hosts, { onClick: (i) => go('assets', { asset: i.k }) }) || empty('None'));
    const tactics = Object.keys(d.matrix).sort((a, b) => d.matrix[b].reduce((s, x) => s + x.n, 0) - d.matrix[a].reduce((s, x) => s + x.n, 0)); const mxn = Math.max(...d.techniques.map((x) => x.n), 1);
    mx.replaceChildren(tactics.length ? h('div', { class: 'matrix' }, tactics.map((tc) => h('div', { class: 'mcol' }, h('div', { class: 'mhead' }, tc, h('span', { class: 'dim small' }, ` ${d.matrix[tc].length}`)), ...d.matrix[tc].slice(0, 12).map((x) => {
      const b = h('button', { class: 'mcell', title: `${x.id} ${x.name} — ${num(x.n)} alerts on ${x.hosts} host(s)`, onclick: () => go('discover', { index: 'alerts', q: `mitre_ids:${x.id}`, range: f.range }) }, h('b', { class: 'mono' }, x.id), h('span', { class: 'mname' }, x.name || ''), h('span', { class: 'mn' }, num(x.n)));
      b.style.setProperty('--h', String(0.12 + 0.5 * (x.n / mxn))); return b; })))) : empty('No techniques seen.'));
    tb.replaceChildren(d.techniques.length ? table([{ label: 'Technique', render: (x) => h('span', {}, h('a', { class: 'tag tech', href: href('mitre', { tab: 'techniques', technique: x.id, range: f.range, asset: f.asset, demo: f.demo }), title: 'Records and mapping reasons' }, x.id), ' ', x.name, ' ', h('a', { class: 'small', href: 'https://attack.mitre.org/techniques/' + x.id.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer', title: 'Open on attack.mitre.org (external)' }, '↗')) }, { label: 'Tactics', render: (x) => tags(x.tactics) }, { label: 'Alerts', key: 'n' }, { label: 'Hosts', key: 'hosts' }, { label: 'Top rule', render: (x) => ent('rule', x.top_rule) }, { label: 'Last seen', render: (x) => ago(x.last) }], d.techniques, { onRow: (x) => go('discover', { index: 'alerts', q: `mitre_ids:${x.id}`, range: f.range }) }) : empty('No techniques seen.'));
    return h('div', { class: 'stats' }, stat('Mapped alerts', d.kpis.alerts, { tone: 'info' }), stat('Techniques', d.kpis.techniques, { tone: 'info' }), stat('Tactics', d.kpis.tactics, { tone: 'info' }));
  });
  return out;
}

// ------------------------------------------------------------------ Regulatory compliance (PCI DSS / GDPR / HIPAA / NIST 800-53 / TSC / GPG13)
function compliance(f) {
  const fw = f.framework || 'pci_dss'; const out = h('div', {}); const c = { framework: fw, range: f.range, from: f.from, to: f.to, asset: f.asset, demo: f.demo };
  const FWL = [['pci_dss', 'PCI DSS'], ['gdpr', 'GDPR'], ['hipaa', 'HIPAA'], ['nist_800_53', 'NIST 800-53'], ['tsc', 'TSC'], ['gpg13', 'GPG13']];
  out.append(head('Regulatory compliance', 'Alerts whose rule is mapped to a requirement of the selected framework (Wazuh rule groups). This shows where controls are being exercised or violated; it is not a pass/fail audit.'), toolbar(f, { search: false }),
    h('div', { class: 'tabs', role: 'tablist' }, FWL.map(([id, l]) => h('button', { role: 'tab', 'aria-selected': id === fw ? 'true' : 'false', onclick: () => setF({ framework: id }) }, l))));
  const kp = h('div', {}), tr = h('div', {}), ht = h('div', {}), tb = h('div', {});
  out.append(kp, h('div', { class: 'grid g21' }, panel('co.trend', 'Alerts mapped to this framework over time', tr), panel('co.hosts', 'Most affected hosts', ht)), panel('co.req', 'Requirements', tb));
  section(kp, () => api('/compliance' + qs(c)), (d) => {
    tr.replaceChildren(lineChart(d.trend, { bucket: d.range.bucket, onSelect: timeSel(f) }) || empty('No alerts map to this framework in this range.'));
    ht.replaceChildren(barList(d.hosts, { onClick: (i) => go('assets', { asset: i.k }) }) || empty('None'));
    const label = (FWL.find((x) => x[0] === fw) || [])[1];
    tb.replaceChildren(d.requirements.length ? table([{ label: 'Requirement', render: (x) => h('b', { class: 'mono' }, x.id) }, { label: 'Alerts', key: 'n' }, { label: 'Hosts', key: 'hosts' }, { label: 'Highest level', render: (x) => levelBadge(x.level) }, { label: 'Top rule', render: (x) => h('span', {}, ent('rule', x.top_rule), ' ', h('span', { class: 'muted small' }, x.top_desc)) }, { label: 'Last', render: (x) => ago(x.last) }], d.requirements, { onRow: (x) => go('discover', { index: 'alerts', q: `compliance:"${fw}_${x.id}"`, range: f.range }) }) : empty('No requirements triggered.', 'Rules map to different frameworks; try another tab or a wider range.'));
    return h('div', { class: 'stats' }, stat(label + ' alerts', d.kpis.alerts, { tone: 'info' }), stat('Requirements touched', d.kpis.requirements, { tone: 'info' }));
  });
  return out;
}

// ------------------------------------------------------------------ Configuration assessment (Docker CIS / Kubernetes PSS+RBAC checks)
function sca(f) {
  if (f.finding) return configFindingPage(f, { setF, href, header: head });       // one finding on its own page
  // the platform tabs also narrow the check summary above them
  const scopeOf = { server: 'server', docker: 'container', kubernetes: 'k8s' };
  const out = h('div', {}); const c = { severity: f.severity, scope: scopeOf[f.platform] || f.scope, q: f.q, demo: f.demo };
  const sv = h('select', { 'aria-label': 'Severity', onchange: (e) => setF({ severity: e.target.value }) }, [['', 'Any severity'], ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']].map(([v, l]) => h('option', { value: v, selected: (f.severity || '') === v }, l)));
  out.append(head('Configuration assessment', 'Failed configuration checks on Linux and Windows servers (agent 1.5.0 or later), Docker containers and Kubernetes objects. Only what is collected is assessed, and nothing here shows that a system is secure.'), toolbar(f, { noRange: true, noAsset: true, extra: [h('label', {}, 'Severity', sv)], searchHint: 'check id, title, resource or host' }), findingsPanel(f, { setF, href }));
  const kp = h('div', {}), a = h('div', { class: 'mid' }), b = h('div', {}), tb = h('div', {}); out.append(kp, h('div', { class: 'grid g2 even' }, panel('sc.sev', 'Failing resources by severity', a), panel('sc.scope', 'Failing resources by platform', b)), panel('sc.checks', 'Check summary (every failure recorded, including ones since fixed)', tb));
  section(kp, () => api('/sca' + qs(c)), (d) => {
    a.replaceChildren(sevStack(Object.fromEntries(d.severity.map((x) => [x.k, Number(x.n)])), (k) => setF({ severity: k })) || empty('No failing checks.'));
    b.replaceChildren(donut(d.scope.map((x) => ({ k: x.k, label: x.label, n: x.n })), { onClick: (i) => setF({ platform: { container: 'docker', k8s: 'kubernetes', server: 'server' }[i.k] || '' }), pie: true }) || empty('None'));
    const countW = Math.max(1, ...d.checks.map((x) => num(x.resources).length));                      // counts line up by their last digit
    tb.replaceChildren(d.checks.length ? table([{ label: 'Severity', render: (x) => sevBadge(x.severity) }, { label: 'Check', render: (x) => h('span', { class: 'mono' }, x.check_id) }, { label: 'Title', key: 'title' }, { label: 'Platform', render: (x) => scaPlatform(x.scope) }, { label: 'Resources recorded failing', render: (x) => h('span', { class: 'cnt-n cnt-end', style: { minWidth: countW + 'ch' } }, num(x.resources)) }, { label: 'Remediation', key: 'remediation' }, { label: 'Reference', key: 'reference' }], d.checks, { onRow: (x) => scaDrawer(x), rowClass: (x) => 'sev-' + x.severity }) : empty('No checks match.', 'No failure is recorded for these filters. Check the platform coverage above: no data is not the same as no problem.'));
    return h('div', { class: 'stats' }, stat('Failing checks', d.checks.length, { tone: 'info' }), stat('Critical resources', Number((d.severity.find((x) => x.k === 'critical') || {}).n || 0), { tone: 'crit' }), stat('High resources', Number((d.severity.find((x) => x.k === 'high') || {}).n || 0), { tone: 'high' }), stat('Failing resources', d.severity.reduce((s, x) => s + Number(x.n), 0), { tone: 'info' }));
  });
  return out;
}
const scaPlatform = (s) => ({ k8s: 'Kubernetes', container: 'Docker', server: 'Servers' })[s] || s;
function scaDrawer(x) {
  drawer(`${x.check_id}: ${x.title}`, async (b) => {
    const d = await api('/sca/' + encodeURIComponent(x.check_id));
    put(b, h('div', { class: 'row' }, sevBadge(x.severity), h('b', {}, x.title)), kv({ Platform: scaPlatform(x.scope), 'Short remediation': x.remediation, 'Reference stored with the check': x.reference }), h('div', { class: 'row' }, h('button', { type: 'button', class: 'primary', onclick: () => { closeDrawer(); setF({ check: x.check_id, platform: '', state: '' }); window.scrollTo(0, 0); } }, 'Show each resource with its plan')), h('h4', {}, `Resources with a recorded failure (${d.rows.length})`),
      table([{ label: 'Resource', render: (r) => `${r.resource_kind} ${r.namespace ? r.namespace + '/' : ''}${r.resource_name}` }, { label: 'Where', render: (r) => r.cluster || (r.asset_id ? ent('host', r.asset_id, HOSTNAME(r.asset_id)) : '') }, { label: 'Evidence', key: 'evidence' }, { label: 'Last seen', render: (r) => ftime(r.last) }], d.rows));
  });
}

// ------------------------------------------------------------------ Malware detection (what the platform can see: hash IOCs, native process/FIM detections, malware-tagged rules)
const MA_SIGNAL = { hash_ioc: ['Hash indicator', 'File hash equals a hash in a loaded threat-intel feed'], process: ['Process behaviour', 'Native rule on suspicious process activity (e.g. miner, shell in a temp path)'],
  fim: ['File change', 'Native rule on a file-integrity change (e.g. tampered binary or config); a change is not proof of malware'], rule_tag: ['Tagged rule', 'Wazuh rule tagged malware / rootkit / yara / virustotal'] };
const maSignal = (k) => { const m = MA_SIGNAL[k] || [k || 'unknown', '']; return h('span', { class: 'tag', title: m[1] }, m[0]); };
function malware(f) {
  const out = h('div', {}); const c = { range: f.range, from: f.from, to: f.to, asset: f.asset, demo: f.demo };
  out.append(head('Malware detection', 'Detection signals that may point to malware: threat-intel hash matches, native process and file-integrity rules, and Wazuh rules tagged malware, rootkit, yara or virustotal. These are indicators for an analyst to review, not confirmed malware: there is no antivirus engine or YARA scanner in this stack.'), toolbar(f, { search: false }));
  const scope = h('p', { class: 'scope-note muted small', role: 'status' }, 'Loading time range…');
  const kp = h('div', {}), tr = h('div', {}), ru = h('div', {}), hs = h('div', {}), hh = h('div', {}), rw = h('div', {});
  out.append(scope, kp, h('div', { class: 'grid g21' }, panel('ma.trend', 'Detections over time', tr), panel('ma.rules', 'Detections by rule', ru)), panel('ma.recent', 'Recent detections', rw), h('div', { class: 'grid g2' }, panel('ma.hash', 'File-hash indicator matches', hs), panel('ma.hosts', 'Most affected hosts', hh)));
  section(kp, () => api('/malware' + qs(c)), (d) => {
    scope.replaceChildren(h('b', {}, 'Time range: '), `${ftime(d.range.from)} – ${ftime(d.range.to)} (${f.from ? 'custom range' : 'last ' + (f.range || '24h')}). Every number, chart and table on this page uses this range. The “untriaged high+ (24h)” chip in the top bar is a separate fixed 24-hour count for the whole platform.`);
    tr.replaceChildren(lineChart(d.trend, { bucket: d.range.bucket, range: d.range, height: 150, order: ['low', 'medium', 'high', 'critical'], onSelect: timeSel(f) }) || empty('No malware-related detection signals in this range.', 'This is an observation about stored detections, not a statement that hosts are clean.'));
    ru.replaceChildren(barList(d.rules.map((r) => ({ ...r, label: r.label || r.k })), { wrap: true, colorFn: (i) => SEVCOL({ k: band(i.level) }), onClick: (i) => go('security-events', { rule: i.k, range: f.range }) }) || empty('No rules fired in this range.'));
    hs.replaceChildren(d.hashes.length ? table([{ label: 'SHA-256', render: (x) => h('span', { class: 'mono', title: x.ioc_value }, short(x.ioc_value, 20)) }, { label: 'Feed', key: 'feed' }, { label: 'Feed confidence', key: 'confidence' }, { label: 'Matches', key: 'matches' }, { label: 'Hosts', key: 'hosts' }, { label: 'Last', render: (x) => ago(x.last) }], d.hashes, { onRow: () => go('threat-intel', { ioc_type: 'hash', range: f.range }) }) : empty('No file hashes matched a threat-intel feed in this range.'));
    hh.replaceChildren(barList(d.hosts, { onClick: (i) => go('assets', { asset: i.k }) }) || empty('No hosts with detection signals in this range.'));
    rw.replaceChildren(d.rows.length ? table([{ label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Severity', render: (x) => levelBadge(x.level) }, { label: 'Signal', render: (x) => maSignal(x.signal) },
      { label: 'Detection', render: (x) => h('span', {}, x.description, ' ', demoTag(x)) }, { label: 'Host', render: (x) => ent('host', x.asset_id, x.hostname) },
      { label: 'Source', render: (x) => h('span', { class: 'small', title: x.rule_id }, `${x.source || 'unknown'} · ${x.rule_id}`) },
      { label: 'Evidence', render: (x) => h('span', { class: 'small' }, [x.process, x.location].filter(Boolean).join(' · ') || '—', (x.mitre_ids || []).length ? h('span', { class: 'dim' }, ' · ATT&CK ' + x.mitre_ids.slice(0, 3).join(', ')) : null) }], d.rows, { onRow: (x) => alertDrawer(x.alert_id), rowClass: (x) => 'sev-' + band(x.level) }) : empty('No detection signals in this range.'));
    const k = d.kpis; const n = Number(k.alerts); const sg = (key) => Number(k['s_' + key] || 0);
    return h('div', { class: 'stats' },
      stat('Detection signals', n, { tone: n ? 'high' : 'ok', sub: `indicators, not confirmed malware · file ${sg('fim')} · process ${sg('process')} · hash ${sg('hash_ioc')} · tagged ${sg('rule_tag')}` }),
      stat('Hosts with signals', Number(k.hosts), { tone: 'info' }), stat('Distinct rules', Number(k.rules), { tone: 'info' }),
      stat('Hash matches', Number(k.hash_matches), { tone: Number(k.hash_matches) ? 'crit' : 'ok', sub: `events whose file hash is in a loaded threat-intel feed · ${Number(k.hash_indicators)} distinct hash${Number(k.hash_indicators) === 1 ? '' : 'es'}` }));
  });
  return out;
}

// ------------------------------------------------------------------ package detail (opened from IT Hygiene / host software): #/package?name=&asset=&version=
function packagePage(f) {
  const out = h('div', {}); const pr = readPackageParams(f);
  const back = h('div', { class: 'row pk-links' }, h('a', { href: href('hygiene', pr.ok ? { q: pr.name } : {}) }, '‹ Software inventory'), pr.ok ? h('a', { href: href('vulnerabilities', { q: pr.name, status: '' }) }, 'All stored findings for this package ›') : null);
  out.append(head(pr.ok ? `Package ${pr.name}` : 'Package', 'Where this package is installed (one row per host and version), what the loaded CVE feed says about each version, and how fresh that data is.'), back);
  if (!pr.ok) { out.append(empty(pr.error, h('a', { href: href('hygiene') }, 'Go to the software inventory'))); return out; }
  const body = h('div', {});
  out.append(body);
  const dt = (t) => (t ? `${ftime(t)} (${ago(t)})` : 'unknown');
  const badge = (tone, text, title) => h('span', { class: 'badge b-' + tone, title: title || null }, text);
  const ext = (l) => { const u = safeHref(l.url); return u ? h('a', { href: u, target: '_blank', rel: 'noopener noreferrer', 'aria-label': `${l.label} advisory (opens in a new tab)` }, l.label, ' ↗') : null; };
  section(body, () => api('/hygiene/package' + qs({ name: pr.name, asset: pr.asset, version: pr.version, demo: f.demo })), (d) => {
    const hosts = d.hosts; const versions = new Set(hosts.map((x) => x.version));
    const nAff = hosts.filter((x) => x.state === 'affected').length; const cves = d.advisories.filter((a) => a.affects.length);
    const isSel = (x) => !!pr.asset && x.asset_id === pr.asset && (!pr.version || x.version === pr.version);
    const kids = [];
    // what the caller asked for but the latest inventory does not contain
    if (d.context) kids.push(h('div', { class: 'notice', role: 'status' }, d.context.reason === 'inventory_missing'
      ? `No software inventory has been received from ${d.context.hostname}, so it is unknown whether ${d.package} is installed there.`
      : `${d.package} is not in the latest inventory of ${d.context.hostname} (scanned ${ageText(d.context.age_hours)}${d.context.inventory === 'stale' ? ', which is stale' : ''}). It may have been removed since an earlier scan. `, h('a', { href: href('package', { name: d.package }) }, 'Show all hosts')));
    else if (pr.version && !hosts.some((x) => x.version === pr.version && (!pr.asset || x.asset_id === pr.asset))) kids.push(h('div', { class: 'notice', role: 'status' }, `Version ${pr.version} is not in the latest inventory${pr.asset ? ' of that host' : ''}; showing what is installed now.`));
    if (!hosts.length && !d.context) kids.push(empty(`${d.package} is not in the latest software inventory of any host.`, 'Check the package name (matching is exact, ignoring case) or whether the hosts have reported an inventory recently.'));
    if (d.status && !d.status.schema.ok) kids.push(h('div', { class: 'notice state err', role: 'alert' }, h('b', {}, 'Vulnerability data schema is incomplete. '), d.status.schema.problems.join('; '), '. Apply db/clickhouse/migrations/010, 011 and 012 (docs/vulnerability-feed.md); the automatic importer then fills the data. Until then no assessment can be trusted.'));
    kids.push(h('div', { class: 'stats' }, stat('Hosts with this package', new Set(hosts.map((x) => x.asset_id)).size, { tone: 'info', sub: pr.asset ? 'filtered to the selected host' : 'in the latest scan of each host' }), stat('Installed versions', versions.size, { tone: 'info', sub: [...versions].slice(0, 4).join(', ') }),
      stat('Affected installs', nAff, { tone: nAff ? 'high' : 'ok', sub: 'host + version pairs inside an advisory range' }), stat('Matching CVEs', cves.length, { tone: cves.length ? 'high' : 'ok', sub: `${d.advisories.length} advisories for this package in the feed` })));

    // data sources and freshness
    const feedTxt = d.feed.state === 'available' ? `${[...new Set((d.feed.sources || []).map(sourceLabel))].join(', ') || 'unknown source'} · ${num(d.feed.total)} entries for ${num(d.feed.packages)} packages · newest row ${dt(d.feed.newest)}` : `Unavailable: ${d.feed.reason}`;
    const newest = hosts.length ? hosts.map((x) => x.scan).filter(Boolean).sort().pop() : null; const stale = hosts.filter((x) => x.inventory !== 'fresh').length;
    const imp = (st) => { const f = feedBadgeOf(st); const ls = st.last_success, la = st.last_attempt;
      return h('span', {}, badge(f[1], f[0], f[2]), ' ', st.stale_reason ? st.stale_reason + '. ' : '', st.interrupted ? 'A previous import was interrupted and did not finish. ' : '', st.state === 'unsupported' ? st.reason : ls ? `last successful import ${dt(ls.finished)}, ${num(ls.records)} rows${ls.source ? ' from ' + ls.source : ''}${ls.feed_timestamp && !String(ls.feed_timestamp).startsWith('1970') ? '; upstream file dated ' + ftime(ls.feed_timestamp) : ''}` : (st.state === 'schema_missing' ? '' : 'no import recorded'),
        la && la.status === 'failed' ? h('div', { class: 'small', style: { color: 'var(--crit)' } }, `Last attempt ${ago(la.finished)} failed: ${la.message}`) : null); };
    const st = d.status || { schema: { ok: true, problems: [] }, cve: { overall: { state: 'unmanaged' }, by_distro: {} }, index: { by_distro: {} } };
    const perDistro = {}; for (const k of Object.keys(st.cve.by_distro)) perDistro[`${distroLabel(k)}: CVE advisories`] = imp(st.cve.by_distro[k]);
    for (const k of Object.keys(st.index.by_distro)) perDistro[`${distroLabel(k)}: package index`] = imp(st.index.by_distro[k]);
    for (const k of Object.keys(st.cve.by_source || {})) perDistro[`${sourceFeedLabel(k)}: advisories`] = imp(st.cve.by_source[k]);
    kids.push(panel('pk.sources', 'Data sources and freshness', h('div', {}, kv({
      'Automatic import': st.scheduler ? (() => { const sc = schedulerStateOf(st.scheduler.state); return h('span', {}, badge(sc[1], sc[0], sc[2]), ' ', st.scheduler.message ? st.scheduler.message + '. ' : '', st.scheduler.next_run && !String(st.scheduler.next_run).startsWith('1970') ? `Next refresh around ${ftime(st.scheduler.next_run)}.` : ''); })() : '—',
      'CVE feed': h('span', {}, badge(feedBadgeOf(st.cve.overall)[1], feedBadgeOf(st.cve.overall)[0], feedBadgeOf(st.cve.overall)[2]), ' ', feedTxt),
      ...perDistro,
      'Feed notice': d.feed.state !== 'available' ? 'Without a CVE feed no package can be assessed: an empty or unloaded feed is NOT a finding of "no vulnerabilities". ' + (st.scheduler && ['active', 'running', 'error', 'waiting_schema'].includes(st.scheduler.state) ? 'The automatic importer fills it; see "Automatic import" above (docs/vulnerability-feed.md).' : 'The automatic importer is not available: enable it (FEEDS_ENABLED, feeds-worker) or run feedctl.py refresh (docs/vulnerability-feed.md).') : (d.feed.demo ? 'This feed includes the bundled DEMO fixture: a handful of CVEs with simplified ranges. It will miss most real vulnerabilities; import real advisories (automatic import, or feedctl.py refresh).' : ''),
      'Software inventory': hosts.length ? `Newest scan ${dt(newest)}${stale ? ` · ${stale} of ${hosts.length} row(s) older than ${d.stale_after_hours} h or missing` : ` · all within ${d.stale_after_hours} h`}` : 'no rows',
      'Latest available version': d.latest_version.available ? h('span', {}, badge('ok', 'from package index'), ' ', d.latest_version.sources.join('; '), h('div', { class: 'muted small' }, 'This is the newest version the imported distribution repositories offer for the host\'s release, not the upstream project\'s newest release.')) : h('span', {}, badge('medium', 'unavailable'), ' ', d.latest_version.reason, h('div', { class: 'muted small' }, 'Needed: ', d.latest_version.needed)),
      'Version comparison': d.version_note,
      'How to read this': 'A successful import means the data was loaded. It does not mean a package is free of vulnerabilities: only advisories present in the loaded data can be matched.' }))));

    // per host and version
    if (hosts.length) kids.push(panel('pk.hosts', 'Installed versions by host', table([
      { label: 'Host', render: (x) => h('span', {}, ent('host', x.asset_id, x.hostname), ' ', demoTag(x), isSel(x) ? h('span', { class: 'tag', title: 'The host and version you opened this page from' }, 'selected') : null, h('div', { class: 'muted small' }, [x.os_name, x.os_version].filter(Boolean).join(' ') || 'OS unknown'), (x.matched_via || []).length ? h('div', { class: 'muted small' }, `matched via source package ${x.matched_via.join(', ')}`) : null) },
      { label: 'Installed version', render: (x) => h('b', { class: 'mono' }, x.version || '(none)') }, { label: 'Arch', render: (x) => h('span', { class: 'nowrap' }, x.arch) }, { label: 'Ecosystem', render: (x) => h('span', { class: 'small' }, x.ecosystem) },
      { label: 'Inventory scan', render: (x) => h('span', {}, ftime(x.scan), h('div', { class: 'small' }, badge(INVENTORY[x.inventory][1], INVENTORY[x.inventory][0], x.inventory === 'stale' ? `older than ${d.stale_after_hours} h` : null), ' ', ageText(x.inventory_age_hours))) },
      { label: 'Assessment', render: (x) => { const v = x.state === 'no_known_cves' && x.coverage === 'distro_feed_missing' ? ['No known CVEs, distro advisories not loaded', 'medium', 'Only upstream ranges could be checked: no advisories for this host\'s distribution are loaded.'] : verdictOf(x.state); return h('span', {}, badge(v[1], v[0], v[2]), x.coverage === 'package_not_in_feed' && x.state === 'no_known_cves' ? h('div', { class: 'small muted' }, COVERAGE_NOTE.package_not_in_feed) : null, (x.caveats || []).map((c) => h('div', { class: 'small muted' }, c))); } },
      { label: 'Matching CVEs', render: (x) => (x.affecting.length ? x.affecting.map((c) => h('span', {}, ent('cve', c), ' ')) : '—') },
      { label: 'Latest available', render: (x) => { const l = x.latest; if (!l.available) { const f = feedStateOf(l.state); return h('span', { class: 'small' }, badge(f[1], l.state === 'unavailable' ? 'Unavailable' : f[0], f[2]), h('div', { class: 'muted' }, l.reason)); }
        const f = feedStateOf(l.state); return h('span', {}, h('b', { class: 'mono' }, l.value), ' ', badge(LATEST_REL[l.relation][1], LATEST_REL[l.relation][0]), h('div', { class: 'small muted' }, `${l.source_ref} · fetched ${ago(l.fetched)}`),
          ['stale', 'failed_with_previous', 'partial'].includes(l.state) || l.stale ? h('div', { class: 'small' }, badge(f[1], l.state === 'current' ? 'Index is old' : f[0], f[2]), l.last_import && l.last_import.status === 'failed' ? ` last refresh failed: ${l.last_import.message}` : '') : null); } },
      { label: 'Fix / upgrade', render: (x) => (x.state !== 'affected' ? '—' : x.upgrade ? h('span', {}, 'Upgrade to ', h('b', { class: 'mono' }, x.upgrade.version), ' or later', h('div', { class: 'small muted' }, `fixed version per ${sourceLabel(x.upgrade.source) || 'the feed'}; not necessarily the latest`)) : h('span', { class: 'muted' }, 'No fixed version is available in the advisory data.')) }],
      hosts, { rowClass: (x) => (isSel(x) ? 'sel' : '') })));

    // advisories
    kids.push(panel('pk.advisories', 'Advisories for this package', d.advisories.length ? table([
      { label: 'CVE', render: (a) => h('span', {}, ent('cve', a.cve_id), a.exploit_known ? h('span', { class: 'badge b-high', title: 'Flagged as known exploited in the feed' }, 'exploited') : null) }, { label: 'Severity', render: (a) => sevBadge(a.severity) }, { label: 'CVSS', key: 'cvss' },
      { label: 'Summary', render: (a) => h('span', { class: 'wrap-cell' }, a.description || '—') }, { label: 'Affected versions', render: (a) => h('span', { class: 'mono small' }, rangeText(a.version_start, a.version_end)) },
      { label: 'Fixed in', render: (a) => (a.fixed_version ? h('b', { class: 'mono' }, a.fixed_version) : h('span', { class: 'muted' }, 'no fix version in the data')) },
      { label: 'Installed and affected', render: (a) => (a.affects.length ? a.affects.map((x) => { const [tn, tl] = C.FINDING_STATE[x.finding] || C.FINDING_STATE.unknown; return h('div', { class: 'small' }, `${x.hostname} @ ${x.version} `, h('span', { class: 'badge b-' + tn, title: C.FINDING_TIP + (x.finding_status ? ` Status: ${x.finding_status}.` : '') }, tl)); }) : h('span', { class: 'muted small' }, 'none of the installed versions')) },
      { label: 'Source', render: (a) => h('span', { class: 'small' }, `${sourceLabel(a.source) || 'feed'}`, h('div', { class: 'muted' }, `published ${String(a.published || '').slice(0, 10) || 'unknown'} · feed updated ${ago(a.updated)}`)) },
      { label: 'Applies as', render: (a) => (a.ecosystem ? h('span', { class: 'small' }, badge('ok', `${distroLabel(a.distro) || a.ecosystem} advisory`), h('div', { class: 'muted' }, 'distro version rules: backports respected')) : h('span', { class: 'small' }, badge('low', 'upstream range'), h('div', { class: 'muted' }, 'revisions and backports ignored'))) },
      { label: 'Advisory', render: (a) => h('span', { class: 'small' }, (a.links || []).map(ext).filter(Boolean).map((l) => h('div', {}, l))) }], d.advisories)
      : empty(d.feed.state === 'available' ? 'The loaded CVE feed has no advisories for this package name.' : 'CVE data is unavailable, so advisories cannot be listed.', d.feed.state === 'available' ? 'This is not proof the package is free of vulnerabilities: the feed only covers the packages listed in it.' : undefined)));

    // stored findings (produced by the processor at scan time)
    if (d.findings === null) kids.push(h('div', { class: 'notice' }, 'Stored findings could not be read right now; the assessment above is computed from the inventory and the CVE feed.'));
    else if (d.findings.length) kids.push(panel('pk.findings', 'Tracked findings', table([{ label: 'CVE', render: (x) => ent('cve', x.cve_id) }, { label: 'Severity', render: (x) => sevBadge(x.severity) }, { label: 'Host', render: (x) => ent('host', x.asset_id, x.hostname) }, { label: 'Installed', render: (x) => h('span', { class: 'mono' }, x.installed) },
      { label: 'Fixed in', render: (x) => x.fixed_version || '—' }, { label: 'Status', render: (x) => h('span', { class: 'badge b-' + (x.status === 'resolved' ? 'ok' : 'medium') }, x.status) }, { label: 'Last seen', render: (x) => ftime(x.last_seen) }], d.findings, { onRow: (x) => vulnDrawer(x.finding_id) })));
    return h('div', {}, kids);
  });
  return out;
}

// ------------------------------------------------------------------ IT hygiene (fleet-wide software + processes; ports have their own page)
function hygiene(f) {
  const tab = f.tab || 'software'; const out = h('div', {});
  out.append(head('IT hygiene', 'What is installed and running across the fleet, from each host\'s latest inventory snapshot.'), toolbar(f, { noRange: true, noAsset: true, searchHint: 'name…' }), tabsBar(f, [['software', 'Software'], ['processes', 'Processes']]));
  const box = h('div', {});
  out.append(panel(tab === 'software' ? 'hy.software' : 'hy.processes', tab === 'software' ? 'Installed software (fleet)' : 'Running processes (fleet)', box, h('a', { class: 'small', href: href('ports') }, 'Open ports ›')));
  const pg = (d) => pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }), (n) => setF({ limit: String(n), offset: '' }));
  if (tab === 'software') section(box, () => api('/hygiene/software' + qs({ q: f.q, limit: f.limit || 50, offset: f.offset, sort: f.sort, order: f.order })), (d) => d.rows.length ? h('div', {}, table([{ label: 'Package', sort: 'name', render: (x) => h('b', {}, x.name) }, { label: 'Versions', sort: 'versions', render: (x) => h('span', {}, x.versions, h('span', { class: 'dim small mono' }, ' ' + (x.sample || []).join(', '))) }, { label: 'Hosts', sort: 'hosts', key: 'hosts' }, { label: '', render: (x) => h('a', { class: 'small', href: packageHref({ name: x.name }), 'aria-label': `Versions and vulnerabilities of ${x.name}` }, 'vulnerabilities ›') }], d.rows, { sort: sortOf(f, 'hosts'), onSort: onSort(f) }), pg(d)) : null, 'No software inventory yet.');
  else section(box, () => api('/hygiene/processes' + qs({ q: f.q, limit: f.limit || 50, offset: f.offset, sort: f.sort, order: f.order })), (d) => d.rows.length ? h('div', {}, table([{ label: 'Process', sort: 'name', render: (x) => ent('process', x.name) }, { label: 'Executable', render: (x) => h('span', { class: 'mono' }, x.exe || '') }, { label: 'Users', render: (x) => (x.users || []).join(', ') }, { label: 'Instances', sort: 'count', key: 'count' }, { label: 'Hosts', sort: 'hosts', key: 'hosts' }], d.rows, { sort: sortOf(f, 'hosts'), onSort: onSort(f) }), pg(d)) : null, 'No process snapshots yet.');
  return out;
}

// ------------------------------------------------------------------ Rules & decoders catalog (read-only view of the loaded Wazuh ruleset)
// refresh re-runs the page's data sections only: a full render() would close the rule drawer a person is working in
const rulesUi = () => ({ setF, go, href, can, refresh: () => REFRESH.forEach((x) => x.el.isConnected && x.run()) });
function rules(f) {
  const tab = f.tab || 'rules'; const out = h('div', {});
  setRulesUi(rulesUi());
  out.append(head('Detection rules', 'The built-in Wazuh ruleset plus the Wazuh and custom rules managed here. A rule does nothing until a person enables it. To quiet a noisy rule for one host, account or source, use a Suppression.'));
  if (tab === 'editor') { editorTab(out, f); return out; }
  out.append(tabsBar(f, [['rules', 'Rules'], ['changes', 'Change history'], ['suppressions', 'Suppressions'], ['decoders', 'Decoders']]));
  const box = h('div', {});
  const pg = (d) => pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }), (n) => setF({ limit: String(n), offset: '' }));
  if (tab === 'rules') {
    rulesList(out, f);
  } else if (tab === 'changes') {
    changesTab(out);
  } else if (tab === 'suppressions') {
    suppressionsTab(out, f);
  } else {
    out.append(h('div', { class: 'toolbar' }, h('label', {}, 'Search', h('input', { type: 'search', value: f.q || '', placeholder: 'name, program, parent', onkeydown: (e) => e.key === 'Enter' && setF({ q: e.target.value }) }))), panel('ru.decoders', 'Decoders', box));
    section(box, () => api('/decoders' + qs({ q: f.q, limit: f.limit || 50, offset: f.offset })), (d) => d.rows.length ? h('div', {}, table([{ label: 'Name', render: (x) => h('b', { class: 'mono' }, x.name) }, { label: 'Parent', key: 'parent' }, { label: 'Program', key: 'program' }, { label: 'Pre-match', render: (x) => h('span', { class: 'mono small' }, x.prematch) }, { label: 'Extracts', render: (x) => h('span', { class: 'mono small' }, x.fields) }, { label: 'File', render: (x) => h('span', { class: 'dim small' }, x.file) }], d.rows), pg(d)) : null, 'No decoders match.');
  }
  return out;
}

// ---- rule suppressions (docs/suppressions.md): narrow, expiring, reviewed here. The processor stops raising the alert; the event is kept and tagged `suppressed:<id>`.
function suppressDialog(a, done) {
  const scopes = O.scopesFor(a);
  modal('Suppress this rule', (b, close) => {
    const err = h('div', { class: 'err', role: 'alert' });
    const scope = h('select', { 'aria-label': 'Suppress for' }, scopes.map(([v, l]) => h('option', { value: v }, `${l}: ${v === 'asset' ? (a.hostname || a.asset_id) : v === 'user' ? a.user : a.src_ip}`)));
    const days = h('select', { 'aria-label': 'Expires after' }, O.SUPPRESS_DAYS.map(([v, l]) => h('option', { value: v, selected: v === 7 }, l)));
    const why = h('textarea', { rows: 3, 'aria-label': 'Reason', placeholder: 'Why is this activity expected? (at least 10 characters)' });
    const go1 = h('button', { class: 'primary' }, 'Suppress');
    go1.addEventListener('click', async () => {
      err.textContent = ''; const r = O.suppressionBody({ alert: a, scope: scope.value, days: days.value, reason: why.value }); if (r.error) { err.textContent = r.error; return; }
      go1.disabled = true;
      try { const x = await api('/suppressions', { method: 'POST', body: r.body }); close(); toast(`Suppression ${x.suppression_id} created; it ends ${ftime(x.expires_ts)}`); if (done) done(); }
      catch (e) { err.textContent = e.message; go1.disabled = false; }
    });
    put(b, h('div', { class: 'notice' }, O.SUPPRESS_NOTE), kv({ Rule: h('span', { class: 'mono' }, a.rule_id), Detection: a.description }), h('label', { class: 'fl' }, 'Suppress for', scope), h('label', { class: 'fl' }, 'Expires after', days), h('label', { class: 'fl' }, 'Reason (required)', why), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
  });
}
function suppressionsTab(out, f) {
  const st = f.status || 'active'; const box = h('div', {}); const kp = h('div', {});
  out.append(h('div', { class: 'toolbar' }, h('label', {}, 'Show', h('select', { 'aria-label': 'Show', onchange: (e) => setF({ status: e.target.value }) }, [['active', 'Active'], ['expired', 'Expired'], ['removed', 'Removed'], ['all', 'All']].map(([v, l]) => h('option', { value: v, selected: st === v }, l)))), h('span', { class: 'grow' }), exportButton('/suppressions', { status: st })), kp, panel('ru.suppressions', 'Rule suppressions', box));
  section(box, () => api('/suppressions' + qs({ status: st })), (d) => {
    kp.replaceChildren(h('div', { class: 'stats' }, stat('Active', d.counts.active || 0, { tone: 'info' }), stat('Expired', d.counts.expired || 0, { tone: 'ok' }), stat('Removed', d.counts.removed || 0, { tone: 'ok' })));
    const remove = (x) => modal('Remove suppression', (b, close) => {
      const err = h('div', { class: 'err', role: 'alert' }); const why = h('textarea', { rows: 2, 'aria-label': 'Reason', placeholder: 'Why is it no longer needed?' }); const go1 = h('button', { class: 'primary' }, 'Remove');
      go1.addEventListener('click', async () => { err.textContent = ''; go1.disabled = true; try { await api(`/suppressions/${encodeURIComponent(x.suppression_id)}/remove`, { method: 'POST', body: { reason: why.value } }); close(); toast('Removed: alerts for this rule resume within about a minute'); render(); } catch (e) { err.textContent = e.message; go1.disabled = false; } });
      put(b, h('p', {}, `${O.suppressionSummary(x)}`), h('label', { class: 'fl' }, 'Reason', why), err, h('div', { class: 'row' }, go1, h('button', { onclick: close }, 'Cancel')));
    });
    return h('div', {}, h('p', { class: 'small muted' }, d.note + ` Up to ${d.limits.max_days} days per suppression.`), d.hits_note ? h('div', { class: 'notice' }, d.hits_note) : null,
      d.rows.length ? table([
        { label: 'Rule', render: (x) => (/^(wazuh-\d+|sx-usr-[0-9a-f]{8})$/.test(x.rule_id) ? h('button', { class: 'lnk mono', onclick: () => ruleDrawer(x.rule_id) }, x.rule_id) : h('span', { class: 'mono' }, x.rule_id)) },
        { label: 'Scope', render: (x) => h('span', { class: 'small' }, O.suppressionSummary(x).split(' · ').slice(1).join('')) },
        { label: 'State', cls: 'nw', render: (x) => h('div', {}, h('span', { class: 'badge ' + ({ active: 'b-ok', expired: 'b-muted', removed: 'b-muted' }[x.state]) }, O.SUPPRESSION_STATE[x.state][1]), h('div', { class: 'muted small' }, x.state === 'removed' ? `by ${x.removed_by} · ${ftime(x.removed_ts)}` : `ends ${ftime(x.expires_ts)}`)) },
        { label: 'Reason', render: (x) => h('span', { class: 'small' }, x.reason, x.removed_reason ? h('div', { class: 'muted' }, 'Removed: ' + x.removed_reason) : null) },
        { label: 'Created', cls: 'nw', render: (x) => h('span', { class: 'small' }, x.created_by, h('div', { class: 'muted' }, ftime(x.created_ts))) },
        { label: 'Held back (30 d)', cls: 'nw', render: (x) => (Number(x.held_back_30d) ? h('a', { href: href('discover', { index: 'events', q: `rule_groups:"suppressed:${x.suppression_id}"`, range: '30d' }), title: 'The events behind the alerts that were not raised' }, `${num(x.held_back_30d)} event(s)`) : h('span', { class: 'muted' }, '0')) },
        { label: '', render: (x) => (x.state === 'active' && can('allowlist') ? h('button', { class: 'mini-btn', onclick: () => remove(x) }, 'Remove') : null) }], d.rows) : empty(st === 'active' ? 'No active suppressions.' : 'Nothing to show.', 'To quiet a noisy rule, open one of its alerts and choose "Suppress this rule…".'));
  });
}
function ruleDrawer(id) {
  setRulesUi(rulesUi());
  openRule(id);
}

// ------------------------------------------------------------------ UEBA (user and entity behaviour analytics; docs/ueba.md)
// Findings are deviations from an entity's OWN history, never verdicts: nothing on this page says malicious, compromised or normal. The detections run in the ai service; this page reads
// what they stored and writes only what an analyst decides (status, assignee, verdicts, expiring suppressions).
let UEBA_DETS = [];
function uebaAlertBanner(ctx) {
  const u = (ctx && ctx.ueba) || null; if (!u) return null;
  return h('div', { class: 'notice' }, h('b', {}, 'UEBA anomaly (unconfirmed). '), u.label, h('div', { class: 'small' }, `${u.detection.replace(/_/g, ' ')} · score ${u.score} · severity ${u.severity} · confidence ${u.confidence} (data quality)${u.analyst_escalated ? ' · escalated by an analyst' : ''}`), h('div', {}, u.reason),
    u.finding_id ? h('button', { type: 'button', onclick: () => { closeDrawer(); uebaDrawer(u.finding_id); } }, 'Open the UEBA finding (baseline, score components, source events)') : null);
}
const uBadge = (tone, text, title) => h('span', { class: 'badge b-' + tone, title: title || null }, text);
function uebaPage(f) {
  const out = h('div', {}); const tab = ['overview', 'findings', 'entities', 'coverage'].includes(f.tab) ? f.tab : 'findings';
  out.append(head('UEBA: behaviour that differs from an entity\'s own history', 'User and entity behaviour analytics. An anomaly is a statistical deviation from what that account or host normally does. It is not evidence of compromise or intent.'),
    tabsBar({ tab }, [['findings', 'Findings'], ['overview', 'Detection health'], ['entities', 'Baselines'], ['coverage', 'Coverage and limits']]));
  const body = h('div', {}); out.append(body);
  const common_ = { range: f.range, from: f.from, to: f.to, asset: f.asset, demo: f.demo };
  if (tab === 'findings') uebaFindings(f, body, common_);
  else if (tab === 'overview') uebaOverview(body);
  else if (tab === 'entities') uebaEntities(f, body);
  else uebaCoverage(body);
  return out;
}
function uebaOverview(body) {
  const notice = h('div', {}), box = h('div', {}); body.append(notice, panel('ue.overview', 'Detection health', box));
  section(box, () => api('/ueba/overview'), (d) => {
    UEBA_DETS = d.detections.map((x) => x.id);
    put(notice, d.mode === 'shadow' ? h('div', { class: 'notice' }, SHADOW_NOTE) : d.mode === 'alerts' ? h('div', { class: 'notice' }, 'Alerts mode: findings that pass the policy gates also create one UEBA-labelled alert each (level 10 at most).') : d.mode === 'off' ? h('div', { class: 'notice state err' }, 'UEBA_MODE=off: nothing is being judged.') : null,
      d.note ? h('div', { class: 'notice state err', role: 'alert' }, d.note) : null, d.schema && d.schema !== 'ok' && d.schema !== 'unchecked' ? h('div', { class: 'notice state err', role: 'alert' }, 'Database schema: ' + d.schema + '. Apply db/clickhouse/migrations/013_ueba.sql.') : null, d.worker === null ? h('div', { class: 'notice' }, 'The ai service could not be reached for its own status; the runs below come from the database.') : null);
    return table([{ label: 'Detection', render: (x) => h('div', {}, h('b', {}, x.title), h('div', { class: 'small muted' }, x.entity === 'host' ? 'per host' : 'per user account')) },
      { label: 'State', render: (x) => { const s = detectionStateOf(x.state); return h('span', {}, uBadge(s[1], s[0], s[2]), x.last_run ? h('div', { class: 'small muted' }, `last run ${runAge(x.last_run.age_min)}`) : null, x.last_run && x.last_run.error ? h('div', { class: 'small', style: { color: 'var(--crit)' } }, x.last_run.error) : null); } },
      { label: 'Could judge / could not', render: (x) => (x.last_run ? h('span', {}, `${num(x.last_run.evaluated)} judged`, h('div', { class: 'small muted' }, `${num(x.last_run.insufficient)} with too little history${x.last_run.suppressed ? ` · ${num(x.last_run.suppressed)} suppressed` : ''}`)) : '—') },
      { label: 'Baselines', render: (x) => h('span', {}, `${num(x.baseline.judgeable)} of ${num(x.baseline.entities)} usable`, h('div', { class: 'small muted' }, Object.entries(x.baseline.quality).filter(([k]) => k !== 'sufficient').map(([k, n]) => `${n} ${qualityOf(k)[0].toLowerCase()}`).join(' · '))) },
      { label: 'Telemetry', render: (x) => (x.last_run && x.last_run.telemetry_stale ? uBadge('high', `${x.last_run.telemetry_stale} host(s) silent`, 'Hosts whose heartbeat is missing: their silence is not "normal"') : x.last_run ? 'reporting' : '—') },
      { label: 'Open findings', render: (x) => Object.entries(x.open_findings).map(([k, n]) => h('span', {}, sevBadge(k), ' ', n, ' ')) },
      { label: 'Analyst verdicts', render: (x) => (x.feedback.false_positive + x.feedback.escalate ? h('span', { title: 'Escalated vs false-positive verdicts; an interval, because small samples say little' }, `${x.feedback.escalate} escalated / ${x.feedback.false_positive} false positive`, h('div', { class: 'small muted' }, `95% interval for escalated share ${Math.round(100 * x.feedback.ci95[0])}–${Math.round(100 * x.feedback.ci95[1])}%`)) : h('span', { class: 'muted' }, 'none yet')) }], d.detections);
  });
}
function uebaFindings(f, body, common_) {
  const dets = UEBA_DETS.length ? Promise.resolve(UEBA_DETS) : api('/ueba/overview').then((d) => (UEBA_DETS = d.detections.map((x) => x.id)), () => UEBA_DETS);
  const mk = (name, opts, val) => h('select', { 'aria-label': name, onchange: (e) => setF({ [name]: e.target.value, offset: '' }) }, [['', 'any']].concat(opts).map(([v, l]) => h('option', { value: v, selected: (val || '') === v }, l)));
  const ent = h('input', { type: 'search', 'aria-label': 'Entity (user or host)', placeholder: 'user or host…', value: f.entity || '', onkeydown: (e) => e.key === 'Enter' && setF({ entity: e.target.value.trim(), offset: '' }) });
  const asg = h('input', { type: 'search', 'aria-label': 'Assignee', placeholder: 'assignee…', value: f.assignee || '', onkeydown: (e) => e.key === 'Enter' && setF({ assignee: e.target.value.trim(), offset: '' }) });
  const bar = h('div', { class: 'toolbar', role: 'search' });
  const filt = h('div', { class: 'row', style: { flexWrap: 'wrap', gap: '8px', margin: '8px 0' } });
  body.append(toolbar(f, { search: false, savedFilters: false }), filt, bar);
  dets.then((ids) => {
    put(filt, h('label', { class: 'inline' }, 'Entity', ent), h('label', { class: 'inline' }, 'Detection', mk('detection', ids.map((i) => [i, i.replace(/_/g, ' ')]), f.detection)), h('label', { class: 'inline' }, 'Severity', mk('severity', SEVERITY_OPTIONS.map((x) => [x, x]), f.severity)),
      h('label', { class: 'inline' }, 'Confidence', mk('confidence', CONFIDENCE_OPTIONS.map((x) => [x, x]), f.confidence)), h('label', { class: 'inline' }, 'Status', mk('status', STATUS_OPTIONS.map((x) => [x, statusLabel(x)]), f.status)),
      h('label', { class: 'inline' }, 'Assignee', asg), activeFilters(f).length ? h('button', { type: 'button', onclick: () => setF({ entity: '', detection: '', severity: '', confidence: '', status: '', assignee: '', offset: '' }) }, 'Clear filters') : null);
  });
  const box = h('div', {}); body.append(panel('ue.findings', 'Behaviour findings', box));
  section(box, async () => { const ids = await dets; return api('/ueba/findings' + qs({ ...findingsQuery(f, ids), limit: f.limit || 50, offset: f.offset })); }, (d) => {
    const head_ = h('div', { class: 'notice' }, d.label, h('div', { class: 'small muted' }, SEVERITY_NOTE + ' ' + CONFIDENCE_NOTE));
    if (!d.rows.length) return h('div', {}, head_, empty('No findings match.', activeFilters(f).length || f.range ? 'Widen the time range or clear a filter. No findings is NOT a statement that nothing unusual happened: see "Detection health" for how much could be judged.' : 'See "Detection health": if detections ran but had too little history, nothing can be reported yet.'));
    return h('div', {}, head_, table([{ label: 'Score', sort: 'score', render: (x) => h('b', {}, x.score) }, { label: 'Severity', render: (x) => sevBadge(x.severity) }, { label: 'Confidence', render: (x) => uBadge(x.confidence === 'high' ? 'ok' : 'medium', x.confidence, CONFIDENCE_NOTE) },
      { label: 'Entity', render: (x) => h('span', {}, ENTITY_LABEL(x), x.synthetic ? demoTag(x) : null) }, { label: 'Detection', render: (x) => h('span', {}, x.title.split(':')[0], h('div', { class: 'small muted' }, x.detection.replace(/_/g, ' '))) },
      { label: 'Window', render: (x) => h('span', { class: 'nowrap' }, ftime(x.window_start)) }, { label: 'Status', render: (x) => uBadge(STATUS_TONE[x.status] || 'medium', statusLabel(x.status)) }, { label: 'Assignee', key: 'assignee' },
      { label: 'Alert', render: (x) => (x.alert_id ? h('button', { class: 'lnk', onclick: (e) => { e.stopPropagation(); alertDrawer(x.alert_id); } }, 'open alert') : x.alert_state ? h('span', { class: 'small muted', title: 'What the alert policy decided for this finding' }, x.alert_state.replace(/_/g, ' ')) : '') }],
      d.rows, { onRow: (x) => uebaDrawer(x.finding_id) }), pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }), (n) => setF({ limit: String(n), offset: '' })));
  });
}
function uebaDrawer(id) {
  fullPageFor('#/open?panel=ueba&id=' + encodeURIComponent(id));
  drawer('UEBA finding', async (b) => {
    const d = await api('/ueba/findings/' + encodeURIComponent(id)); const f = d.finding; const st = scoreTable(f.components, f.score);
    const lines = (arr) => h('ul', { class: 'plain' }, arr.filter(Boolean).map((x) => h('li', {}, x)));
    const status = h('select', { 'aria-label': 'Status' }, SETTABLE.map((s) => h('option', { value: s, selected: f.status === s }, statusLabel(s)))); if (!SETTABLE.includes(f.status)) status.prepend(h('option', { value: '', selected: true }, statusLabel(f.status) + ' (set by a verdict)'));
    const assignee = h('input', { type: 'text', 'aria-label': 'Assignee', maxlength: '80', value: f.assignee || '', placeholder: 'assignee' }); const note = h('input', { type: 'text', 'aria-label': 'Note', maxlength: '500', placeholder: 'note (optional)' });
    const reload = () => { closeDrawer(); uebaDrawer(id); REFRESH.forEach((x) => x.run()); };
    const act = async (fn, msg) => { try { await fn(); toast(msg); reload(); } catch (e) { toast(e.message || 'failed'); } };
    const vNote = h('input', { type: 'text', 'aria-label': 'Reason', maxlength: '500', placeholder: 'reason (required for expected / false positive)' });
    const sc = suppressionScope(f.detection, f.observed); const days = h('input', { type: 'number', 'aria-label': 'Days the suppression lasts', min: '1', max: String(sc.whole ? d.limits.suppress_whole_detection_max_days : d.limits.suppress_max_days), value: String(sc.whole ? Math.min(d.limits.suppress_default_days, d.limits.suppress_whole_detection_max_days) : d.limits.suppress_default_days), style: { width: '70px' } });
    const effect = h('div', { class: 'small muted', 'aria-live': 'polite' }, ''); const showEffect = (v) => { effect.textContent = verdictEffect(v, f, days.value); };
    const vbtn = (v, cls) => h('button', { type: 'button', class: cls || '', title: VERDICT[v][1], onmouseenter: () => showEffect(v), onfocus: () => showEffect(v), onclick: () => act(() => api(`/ueba/findings/${encodeURIComponent(id)}/feedback`, { method: 'POST', body: { verdict: v, note: vNote.value, ...(v === 'expected_activity' ? { days: Number(days.value) } : {}) } }), 'Recorded: ' + verdictLabel(v)) }, VERDICT[v][0]);
    put(b, h('div', { class: 'notice' }, d.label),
      h('h4', {}, f.title), h('div', { class: 'row' }, sevBadge(f.severity), uBadge(f.confidence === 'high' ? 'ok' : 'medium', 'confidence ' + f.confidence, CONFIDENCE_NOTE), h('b', {}, `score ${f.score}`), uBadge(STATUS_TONE[f.status] || 'medium', statusLabel(f.status)), demoTag(f), f.alert ? h('button', { class: 'lnk', onclick: () => { closeDrawer(); alertDrawer(f.alert.alert_id); } }, 'open alert ' + f.alert.alert_id) : (f.alert_state ? h('span', { class: 'small muted' }, 'alert policy: ' + f.alert_state.replace(/_/g, ' ')) : null)),
      h('p', {}, f.reason),
      h('h4', {}, 'What was observed'), lines(observedLines(f)), h('div', { class: 'small muted' }, `Window ${ftimeFull(f.window_start)} to ${ftimeFull(f.window_end)} · first seen ${ftimeFull(f.first_seen)}`),
      h('h4', {}, 'What is usual for this entity (the baseline)'), h('div', { class: 'row' }, uBadge(qualityOf(f.baseline.quality)[1], qualityOf(f.baseline.quality)[0])), lines(baselineLines(f)),
      h('h4', {}, `Why it scored ${f.score}`), table([{ label: 'Component', render: (r) => h('span', {}, h('b', {}, r.label), h('div', { class: 'small muted' }, r.explanation)) }, { label: 'Value', render: (r) => h('span', { class: 'mono' }, `${r.pct}%`) }, { label: 'Weight', render: (r) => h('span', { class: 'mono' }, r.weight) }, { label: 'Points', render: (r) => h('b', {}, r.contribution) }], st.rows),
      h('div', { class: 'small muted' }, `Total ${st.total} of 100. ${st.note}`),
      h('h4', {}, f.evidence_kind === 'process_snapshot' ? 'Source: process snapshots' : 'Source events'), d.evidence.length ? (f.evidence_kind === 'process_snapshot'
        ? table([{ label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Program', key: 'name' }, { label: 'Path', render: (x) => h('span', { class: 'mono' }, x.exe) }, { label: 'User', key: 'user' }], d.evidence)
        : table([{ label: 'Time', render: (x) => ftime(x.ts) }, { label: 'Rule', render: (x) => x.rule_id ? ent('rule', x.rule_id) : '' }, { label: 'User', key: 'user' }, { label: 'Source', render: (x) => x.src_ip ? ent('ip', x.src_ip) : '' }, { label: 'Log message', cls: 'wide', render: msgLink }], d.evidence, { onRow: (x) => eventDrawer(x.event_id) }))
        : h('div', { class: 'muted small' }, 'The source events are no longer available (retention) or could not be matched.'),
      h('div', { class: 'row' }, h('a', { class: 'primary-link', href: huntHash(d.hunt), onclick: () => closeDrawer() }, 'Open this entity and window in Threat Hunting')),
      can('triage') ? h('div', {}, h('h4', {}, 'Lifecycle'), h('div', { class: 'row', style: { flexWrap: 'wrap' } }, status, assignee, note, h('button', { class: 'primary', type: 'button', onclick: () => status.value && act(() => api(`/ueba/findings/${encodeURIComponent(id)}/status`, { method: 'POST', body: { status: status.value, assignee: assignee.value, note: note.value } }), 'Saved') }, 'Save'))) : null,
      can('feedback') ? h('div', {}, h('h4', {}, 'Your verdict'), h('div', { class: 'small muted' }, 'Each verdict has a stated, limited effect. Everything is recorded with your name.'), h('div', { class: 'row', style: { flexWrap: 'wrap' } }, vNote, sc.whole ? h('span', { class: 'small muted' }, 'suppress for') : h('span', { class: 'small muted' }, `suppress ${sc.key} for`), days, h('span', { class: 'small muted' }, 'days')),
        h('div', { class: 'row', style: { flexWrap: 'wrap', margin: '6px 0' } }, vbtn('expected_activity'), vbtn('false_positive'), vbtn('escalate', 'primary'), vbtn('needs_info')), effect) : h('div', { class: 'small muted' }, 'Your role can read findings but not change them.'),
      d.suppressions.length ? h('div', {}, h('h4', {}, 'Active suppressions for this entity'), table([{ label: 'Covers', render: (x) => h('span', { class: 'mono' }, x.match_key === '*' ? 'everything of this kind' : x.match_key) }, { label: 'Why', key: 'note' }, { label: 'By', key: 'created_by' }, { label: 'Until', render: (x) => ftime(x.expires_ts) },
        { label: '', render: (x) => (can('feedback') ? h('button', { class: 'mini-btn', onclick: () => act(() => api(`/ueba/suppressions/${encodeURIComponent(x.suppression_id)}/remove`, { method: 'POST', body: {} }), 'Suppression removed') }, 'Remove') : '') }], d.suppressions)) : null,
      d.history.length || d.feedback.length ? h('div', {}, h('h4', {}, 'History'), table([{ label: 'When', render: (x) => ftime(x.updated_ts || x.created_ts) }, { label: 'What', render: (x) => (x.verdict ? `verdict: ${verdictLabel(x.verdict)}` : `status: ${statusLabel(x.status)}${x.assignee ? ' → ' + x.assignee : ''}`) }, { label: 'By', render: (x) => x.updated_by || x.created_by }, { label: 'Note', key: 'note' }],
        [...d.history, ...d.feedback].sort((a, c) => String(c.updated_ts || c.created_ts).localeCompare(String(a.updated_ts || a.created_ts))))) : null);
  });
}
function uebaEntities(f, body) {
  const inp = h('input', { type: 'search', 'aria-label': 'Entity', placeholder: 'user or host…', value: f.entity || '', onkeydown: (e) => e.key === 'Enter' && setF({ entity: e.target.value.trim(), offset: '' }) });
  const mk = (name, opts, val) => h('select', { 'aria-label': name, onchange: (e) => setF({ [name]: e.target.value, offset: '' }) }, [['', 'any']].concat(opts).map(([v, l]) => h('option', { value: v, selected: (val || '') === v }, l)));
  body.append(h('div', { class: 'row', style: { flexWrap: 'wrap', gap: '8px', margin: '8px 0' } }, h('label', { class: 'inline' }, 'Entity', inp), h('label', { class: 'inline' }, 'Detection', mk('detection', ['failed_login_burst', 'new_login_source', 'unusual_login_hour', 'rare_process', 'privilege_activity_spike'].map((x) => [x, x.replace(/_/g, ' ')]), f.detection)),
    h('label', { class: 'inline' }, 'Baseline', mk('quality', Object.entries(QUALITY).map(([k, v]) => [k, v[0]]), f.quality))));
  const box = h('div', {}); body.append(panel('ue.entities', 'Entity baselines', box));
  section(box, () => api('/ueba/entities' + qs({ detection: f.detection, quality: f.quality, entity: f.entity, limit: f.limit || 50, offset: f.offset })), (d) => h('div', {}, h('div', { class: 'notice' }, d.note, h('div', { class: 'row', style: { marginTop: '6px' } }, Object.entries(d.quality).map(([k, n]) => uBadge(qualityOf(k)[1], `${n} ${qualityOf(k)[0].toLowerCase()}`)))),
    d.rows.length ? table([{ label: 'Entity', render: (x) => h('span', { class: 'mono' }, x.entity_id) }, { label: 'Detection', render: (x) => x.detection.replace(/_/g, ' ') }, { label: 'Baseline', render: (x) => uBadge(qualityOf(x.quality)[1], qualityOf(x.quality)[0]) },
      { label: 'Samples', render: (x) => num(x.samples) }, { label: 'Days with data', render: (x) => `${x.active_days} of ${x.window_days}` }, { label: 'Computed', render: (x) => ftime(x.computed_at) }], d.rows) : empty('No baselines match.', 'Baselines are built by the ai service every few hours. See "Detection health".'),
    pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }), (n) => setF({ limit: String(n), offset: '' }))));
}
function uebaCoverage(body) {
  const box = h('div', {}); body.append(panel('ue.coverage', 'Coverage and limits', box));
  section(box, () => api('/ueba/coverage'), (d) => h('div', {}, h('div', { class: 'notice' }, d.note),
    h('h4', {}, 'What UEBA can detect with the telemetry collected now'), table([{ label: 'Detection', render: (x) => h('span', {}, h('b', {}, x.title), h('div', { class: 'small muted' }, x.signal)) },
      { label: 'Data here', render: (x) => { const s = dataStateOf(x.data_state); return h('span', {}, uBadge(s[1], s[0], s[2]), h('div', { class: 'small muted' }, `${num(x.live.signal_events_7d || 0)} matching in 7 d${x.live.with_user_pct != null ? ` · ${x.live.with_user_pct}% with a user` : ''}`)); } },
      { label: 'Needs', render: (x) => h('ul', { class: 'plain small' }, x.needs.map((n) => h('li', {}, n))) }, { label: 'Judges an entity when', render: (x) => x.min_data },
      { label: 'Flags when', render: (x) => x.anomaly_when }, { label: 'Known limits', render: (x) => h('ul', { class: 'plain small' }, x.limits.map((n) => h('li', {}, n))) }], d.detections),
    h('h4', {}, 'What it cannot detect (needs data that is not collected)'), table([{ label: 'Capability', render: (x) => h('b', {}, x.title) }, { label: 'Needs', key: 'needs' }], d.unsupported)));
}

// ------------------------------------------------------------------ SOC overview (L1 analyst view; docs/soc-overview.md)
// Read-only. Every panel loads on its own (own loading / error / stale-refresh state from `section`), uses the SAME scope (range, asset, severity, demo) and states it,
// and says when its data is missing, stopped or not collected instead of drawing an empty chart that looks like "all clear".
function socStateNotice(d) {
  const st = S.DATA_STATE[d.data_state] || null; if (!st || d.data_state === 'available') return null;
  return h('div', { class: 'notice' + (d.data_state === 'unsupported' || d.data_state === 'stale' || d.data_state === 'no_signal' ? ' state err' : ''), role: d.data_state === 'available' ? null : 'status' },
    h('b', {}, st[0] + '. '), d.state_note || st[2], d.data_state === 'stale' && d.lag_min != null ? h('div', { class: 'small' }, `Newest stored event: ${S.lagText(d.lag_min)}.`) : null,
    (d.probe_errors || []).length ? h('div', { class: 'small' }, 'Some health queries failed: ' + d.probe_errors.join('; ')) : null);
}
function socMissing(d) {
  const m = (d.missing || []); if (!m.length) return null;
  return h('details', { class: 'small' }, h('summary', {}, `${m.length} source(s) missing or silent: what would enable them`),
    h('ul', { class: 'plain' }, m.map((x) => h('li', {}, h('b', {}, x.title), ' ', uBadge(x.state === 'unsupported' ? 'high' : 'medium', x.state === 'unsupported' ? 'not collected' : 'no data in 7 d'), h('div', { class: 'muted' }, x.enable)))));
}
const socScope = (d) => h('div', { class: 'small muted' }, h('b', {}, 'Window and scope: '), d.scope_text);
// one panel: loads /api/soc/<name>, shows the data-state notice first, then the content, then the window/scope line. `unsupported` panels show no numbers at all.
function socPanel(id, title, f, name, render, extra) {
  const body = h('div', {});
  const box = panel(id, title, body, extra || null);
  section(body, () => api('/soc/' + name + qs(S.socQuery(f))), (d) => {
    if (d.data_state === 'unsupported') return h('div', {}, socStateNotice(d), socMissing(d), socScope(d));
    const inner = render(d);
    return h('div', {}, socStateNotice(d), inner, socMissing(d), socScope(d));
  });
  return box;
}
const socDrill = (hunt, text) => (hunt ? h('a', { class: 'small', href: S.huntLink(hunt), onclick: () => closeDrawer() }, text + ' ›') : null);
function socOverview(f, out) {
  const R = S.socQuery(f);
  out.append(
    socPanel('so.attention', 'Alerts needing attention', f, 'attention', (d) => {
      const g = S.gridRows(d.grid);
      return h('div', {}, h('p', { class: 'small muted' }, d.measures),
        g.rows.length ? table([{ label: 'Severity', cls: 'nw', render: (r) => sevBadge(r.band) }, ...g.cols.map((c) => ({ label: S.statusLabel(c), render: (r) => (r.cells[c] ? h('a', { href: S.alertsHref(f, { severity: r.band, status: c }), title: `Open ${r.cells[c]} ${r.band} alert(s) with status ${S.statusLabel(c)}` }, String(r.cells[c])) : h('span', { class: 'muted' }, '0')) })), { label: 'Total', render: (r) => h('b', {}, String(r.total)) }], g.rows) : empty('No alerts in this scope.', 'That is a count of stored alerts, not a statement that nothing happened: see the data-state notice and Data health.'),
        d.untriaged_top.length ? h('div', {}, h('h4', {}, 'Highest-level alerts still new'), table([{ label: 'Level', cls: 'nw', render: (x) => levelBadge(x.level) }, { label: 'Alert', cls: 'wide', key: 'description' }, { label: 'Host', cls: 'ident', key: 'hostname' }, { label: 'User', cls: 'ident', key: 'user' }, { label: 'When', cls: 'nw', render: (x) => ftime(x.ts) }], d.untriaged_top, { onRow: (x) => alertDrawer(x.alert_id), rowClass: (x) => 'sev-' + band(x.level) })) : null);
    }, h('a', { class: 'small', href: S.alertsHref(f, { status: 'new' }) }, 'Open new alerts ›')),
    socPanel('so.auth', 'Authentication activity', f, 'auth', (d) => {
      const rows = S.authRows(d.series); const fts = d.failed_then_success || [];
      return h('div', {}, h('p', { class: 'small muted' }, d.measures),
        rows.length ? stackedBars(rows, { bucket: d.bucket, order: ['success', 'failed'], colors: S.AUTH_COLORS, onSelect: timeSel(f) }) : empty('No logons recorded in this scope.', 'See the data-state notice: missing authentication sources look the same as a quiet system.'),
        h('div', { class: 'row small' }, socDrill(d.hunt_failed, 'Failed logons in Threat Hunting'), socDrill(d.hunt_success, 'Successful logons in Threat Hunting')),
        h('h4', {}, `Failures followed by a success (≥ ${d.threshold.failures} failures within ${d.threshold.window_min} min before it)`),
        fts.length ? table([{ label: 'Account', cls: 'ident', key: 'user' }, { label: 'Host', cls: 'ident', render: (x) => x.hostname || x.asset_id }, { label: 'Failures', cls: 'nw num', key: 'failures' }, { label: 'First failure', cls: 'nw', render: (x) => ftime(x.first_failure) }, { label: 'Success', cls: 'nw', render: (x) => ftime(x.success) },
          { label: 'Same source', render: (x) => (x.same_source ? 'yes' : 'no') }, { label: 'Why it is listed', cls: 'wider', render: (x) => h('span', { class: 'small' }, x.reason) }, { label: '', cls: 'nw', render: (x) => socDrill(x.hunt, 'Events') }], fts) : h('div', { class: 'muted small' }, 'None in this scope with the current thresholds. ' + d.threshold.note),
        h('div', { class: 'soc-split' }, h('div', {}, h('h4', {}, 'Accounts with most failures'), barList(d.failed_by_user, { wrap: true, onClick: (i) => { location.hash = S.huntLink({ index: 'events', q: `user:"${i.k}" and rule_groups:authentication_failed`, asset: d.scope.asset, from: d.scope.from.replace(' ', 'T') + 'Z', to: d.scope.to.replace(' ', 'T') + 'Z' }); } }) || h('div', { class: 'muted small' }, 'No failed logons name an account.')),
          h('div', {}, h('h4', {}, 'Hosts with most failures'), barList(d.failed_by_host, { wrap: true, onClick: (i) => setF({ asset: i.k }) }) || h('div', { class: 'muted small' }, 'No failed logons.'))),
        d.attribution.failed_events_with_user_pct != null ? h('div', { class: 'small muted' }, `${d.attribution.failed_events_with_user_pct}% of failed logons in the last 7 days name an account.`) : null);
    }),
      socPanel('so.entities', 'Top affected hosts and users', f, 'entities', (d) => h('div', {}, h('p', { class: 'small muted' }, d.measures), h('div', { class: 'soc-split' }, h('div', {}, h('h4', {}, 'Hosts'), barList(d.hosts.map((x) => ({ ...x, label: x.label || x.k })), { onClick: (i) => setF({ asset: i.k }), wrap: true, colorFn: (i) => SEVCOL({ k: band(i.top_level) }) }) || h('div', { class: 'muted small' }, 'No alerts name a host.')),
        h('div', {}, h('h4', {}, 'Accounts'), barList(d.users, { onClick: (i) => { location.hash = S.huntLink(i.hunt); }, wrap: true, colorFn: (i) => SEVCOL({ k: band(i.top_level) }) }) || h('div', { class: 'muted small' }, 'No alerts name an account.'))))),
      socPanel('so.trend', 'Detection trends', f, 'trend', (d) => h('div', {}, h('p', { class: 'small muted' }, d.measures), h('div', { class: 'soc-split' }, h('div', {}, h('h4', {}, 'By severity'), lineChart(S.bandRows(d.by_band), { bucket: d.bucket, order: ['low', 'medium', 'high', 'critical'], onSelect: timeSel(f) }) || empty('No alerts in this scope.')),
        h('div', {}, h('h4', {}, 'By detection source'), lineChart(S.sourceRows(d.by_source), { bucket: d.bucket, onSelect: timeSel(f) }) || empty('No alerts in this scope.'))))),
    socPanel('so.signals', 'High-signal security events', f, 'signals', (d) => h('div', {}, h('p', { class: 'small muted' }, d.measures),
      h('div', { class: 'soc-tiles' }, d.classes.map((c) => h('div', { class: 'soc-tile' }, h('h4', {}, c.title), h('div', { class: 'row' }, h('b', { class: 'num' }, num(c.count)), h('span', { class: 'muted small' }, `alert(s) on ${c.hosts} host(s)`), c.count ? levelBadge(c.top_level) : null, d.data_state !== 'available' || c.data_state !== 'available' ? uBadge(S.dataStateOf(c.data_state)[1], S.dataStateOf(c.data_state)[0], S.dataStateOf(c.data_state)[2]) : null),
        h('p', { class: 'small muted' }, c.why), c.examples.map((x) => h('div', { class: 'small' }, h('button', { class: 'lnk', onclick: () => alertDrawer(x.alert_id) }, x.description), ' ', h('span', { class: 'muted' }, x.hostname || ''))), socDrill(c.hunt, 'All in Threat Hunting')))))),
      socPanel('so.network', 'Network activity', f, 'network', (d) => h('div', {}, h('p', { class: 'small muted' }, d.note), h('div', { class: 'soc-split lead' }, h('div', {}, h('h4', {}, 'Outbound connections to public addresses'), d.outbound.length ? table([{ label: 'Address', cls: 'nw', render: (x) => ent('ip', x.k) }, { label: 'Port', key: 'port', cls: 'nw num' }, { label: 'Hosts', key: 'hosts', cls: 'nw num' }, { label: 'Process', cls: 'trunc', render: (x) => h('span', { title: x.process || '' }, x.process || '') }, { label: 'Last seen', cls: 'nw', render: (x) => ftime(x.last) }], d.outbound, { cls: 'net' }) : h('div', { class: 'muted small' }, 'None in the snapshots for this scope.')),
        h('div', {}, h('h4', {}, 'Threat-intelligence matches'), barList(d.ioc.map((x) => ({ ...x, label: x.k + ' (' + x.indicators + ' indicators)' })), { wrap: true }) || h('div', { class: 'muted small' }, 'No matches in this scope.'), socDrill(d.hunt_ioc, 'IOC alerts in Threat Hunting'))))),
      socPanel('so.apps', 'Application and database activity', f, 'apps', (d) => h('div', {}, h('p', { class: 'small muted' }, d.note), h('div', { class: 'soc-split lead' }, h('div', {}, h('h4', {}, 'Web attack-pattern rules'), d.web_rules.length ? table([{ label: 'Rule', cls: 'wide', render: (x) => x.label || x.k }, { label: 'Level', cls: 'nw', render: (x) => levelBadge(x.top_level) }, { label: 'Hits', cls: 'nw num', key: 'n' }, { label: 'Sources', cls: 'nw num', key: 'sources' }], d.web_rules) : h('div', { class: 'muted small' }, 'No web attack-pattern alerts in this scope.')),
        h('div', {}, h('h4', {}, 'Most active sources'), barList(d.web_sources, { wrap: true, onClick: (i) => { location.hash = S.huntLink({ index: 'alerts', q: `src_ip:"${i.k}"`, asset: d.scope.asset, from: d.scope.from.replace(' ', 'T') + 'Z', to: d.scope.to.replace(' ', 'T') + 'Z' }); } }) || h('div', { class: 'muted small' }, 'None.'), socDrill(d.hunt, 'Web attack alerts in Threat Hunting'))))),
      socPanel('so.cloud', 'Cloud and container events', f, 'cloud', (d) => h('div', {}, h('p', { class: 'small muted' }, d.note), d.runtime_alerts.length ? table([{ label: 'Area', cls: 'nw', key: 'k' }, { label: 'Detection', cls: 'wide', render: (x) => x.label }, { label: 'Level', cls: 'nw', render: (x) => levelBadge(x.top_level) }, { label: 'Hits', cls: 'nw num', key: 'n' }, { label: 'Assets', cls: 'nw num', key: 'assets' }], d.runtime_alerts) : h('div', { class: 'muted small' }, 'No container or Kubernetes alerts in this scope.'),
        d.config_risks.length ? h('div', { class: 'small' }, 'Current configuration risks: ' + d.config_risks.map((r) => `${r.n} ${r.severity} (${r.k})`).join(', ') + '.') : null, socDrill(d.hunt, 'Runtime alerts in Threat Hunting'))));
}
function socSignals(f, out) {
  const body = h('div', {}); out.append(h('div', { class: 'notice' }, S.NOT_PROOF), panel('so.correlation', 'Correlation review signals', body));
  section(body, () => api('/soc/correlations' + qs(S.socQuery(f))), (d) => {
    const un = d.unusual_login;
    return h('div', {}, socStateNotice(d), h('p', { class: 'small muted' }, d.label), h('div', { class: 'small muted' }, `Thresholds: ≥ ${d.thresholds.fail_min} failures within ${d.thresholds.fail_window_min} min (set SOC_FAIL_MIN / SOC_FAIL_WINDOW_MIN); related alerts within ${d.thresholds.proximity_window_min} min (SOC_PROX_WINDOW_MIN).`),
      h('h4', {}, 'Repeated failures followed by a success'), h('p', { class: 'small' }, 'Shown in the Authentication panel on the Overview tab, with the contributing events.'),
      h('h4', {}, 'Unusual login source or time (UEBA)'), un.available ? (un.rows.length ? table([{ label: 'Account', key: 'user' }, { label: 'Host', key: 'hostname' }, { label: 'Finding', key: 'title' }, { label: 'Score', key: 'score' }, { label: 'Confidence', key: 'confidence' }, { label: 'When', cls: 'nw', render: (x) => ftime(x.ts) }], un.rows, { onRow: () => { location.hash = '#/ueba'; } }) : h('div', { class: 'muted small' }, 'No UEBA findings of this kind in this scope. UEBA only judges entities with enough history, so this is not an all-clear.')) : h('div', { class: 'notice state err' }, 'UEBA data is not available (' + un.error + '). Apply migration 013 and enable UEBA.'), h('div', { class: 'small muted' }, un.note), h('a', { class: 'small', href: '#/ueba' }, 'Open UEBA ›'),
      h('h4', {}, 'Suspicious process or command patterns'), d.suspicious_process.length ? table([{ label: 'Level', cls: 'nw', render: (x) => levelBadge(x.level) }, { label: 'Alert', cls: 'wide', key: 'description' }, { label: 'Host', cls: 'ident', key: 'hostname' }, { label: 'User', cls: 'ident', key: 'user' }, { label: 'When', cls: 'nw', render: (x) => ftime(x.ts) }], d.suspicious_process, { onRow: (x) => alertDrawer(x.alert_id) }) : h('div', { class: 'muted small' }, 'No suspicious-process alerts in this scope. Process data is a snapshot every few minutes; short-lived processes can be missed.'),
      h('h4', {}, 'File integrity changes to monitored paths'), d.integrity_changes.length ? table([{ label: 'Path', cls: 'wide', render: (x) => h('span', { class: 'mono' }, x.path) }, { label: 'Changes', key: 'n' }, { label: 'Hosts', key: 'hosts' }, { label: 'Kinds', render: (x) => (x.kinds || []).join(', ') }, { label: 'Last', cls: 'nw', render: (x) => ftime(x.last) }], d.integrity_changes, { onRow: (x) => { location.hash = href('fim', S.keepScope(f, { q: x.path })); } }) : h('div', { class: 'muted small' }, 'No changes to monitored files in this scope.'),
      h('h4', {}, 'Endpoint and network activity close in time'), d.endpoint_and_network.length ? table([{ label: 'Host', render: (x) => x.hostname || x.asset_id }, { label: 'Endpoint alert', cls: 'wide', render: (x) => h('button', { class: 'lnk', onclick: () => alertDrawer(x.endpoint.alert_id) }, x.endpoint.description) }, { label: 'Network alert', cls: 'wide', render: (x) => h('button', { class: 'lnk', onclick: () => alertDrawer(x.network.alert_id) }, x.network.description) }, { label: 'Apart', render: (x) => `${x.gap_s} s` }, { label: 'Why it is listed', cls: 'wider', render: (x) => h('span', { class: 'small' }, x.reason) }], d.endpoint_and_network) : h('div', { class: 'muted small' }, 'None: no host had both an endpoint alert and a threat-intelligence match within the window.'),
      socScope(d));
  });
}
function socHealth(f, out) {
  const body = h('div', {}), ret = h('div', {}), aud = h('div', {}); out.append(panel('so.health', 'Data source health', body), panel('so.retention', 'Retention and integrity', ret));
  section(body, () => api('/soc/health' + qs(S.socQuery(f))), (d) => {
    const ing = d.ingestion;
    put(ret, h('div', {}, h('div', { class: 'row' }, h('b', {}, 'Oldest stored event: '), d.retention.oldest_event ? ftimeFull(d.retention.oldest_event) : 'none', d.retention.held_days != null ? h('span', { class: 'muted' }, ` (${d.retention.held_days} days held)`) : null), h('div', { class: 'row' }, h('b', {}, 'Newest stored event: '), d.retention.newest_event ? ftimeFull(d.retention.newest_event) : 'none'),
      h('div', { class: 'row' }, h('b', {}, 'Events stored: '), d.retention.events_total != null ? num(d.retention.events_total) : 'unknown'), h('p', { class: 'small muted' }, d.retention.note),
      h('div', { class: 'notice' }, h('b', {}, 'Not verified by this application: '), d.not_verified.join(' '))));
    return h('div', {}, socStateNotice(d),
      h('div', { class: 'row' }, uBadge(S.ageTone(ing.lag_min, ing.stale_after_min), 'Newest event ' + S.lagText(ing.lag_min)), h('span', { class: 'small muted' }, ing.note)),
      h('h4', {}, 'Agents (by heartbeat)'), h('div', { class: 'row' }, uBadge('ok', d.hosts.reporting + ' reporting'), uBadge(d.hosts.silent_15m_to_1d ? 'medium' : 'ok', d.hosts.silent_15m_to_1d + ' silent 15 min to 1 day'), uBadge(d.hosts.silent_over_1d ? 'high' : 'ok', d.hosts.silent_over_1d + ' silent over 1 day')), h('div', { class: 'small muted' }, d.hosts.note),
      h('h4', {}, 'Event types (last 24 hours)'), d.families.length ? table([{ label: 'Type', key: 'k' }, { label: 'Events', render: (x) => num(x.n_24h) }, { label: 'Newest', render: (x) => h('span', {}, S.lagText(x.age_min)) }], d.families) : h('div', { class: 'muted small' }, 'No events in the last 24 hours.'),
      h('h4', {}, 'Sources: what is collected here'), table([{ label: 'Source', key: 'title' }, { label: 'State', cls: 'nw', render: (x) => { const s = S.dataStateOf(x.data_state); return uBadge(s[1], s[0], s[2]); } }, { label: 'Events or alerts (7 d)', render: (x) => (x.events_7d == null ? '—' : num(x.events_7d)) }], d.sources),
      h('h4', {}, 'Records the pipeline could not parse (24 hours)'), d.dead_letters_24h.error ? h('div', { class: 'notice state err' }, 'Could not read: ' + d.dead_letters_24h.error) : h('div', {}, `${num(d.dead_letters_24h.total)} dead-lettered record(s). `, d.dead_letters_24h.rows.map((r) => h('span', { class: 'tag' }, `${r.k}: ${r.n}`)), h('div', { class: 'small muted' }, d.dead_letters_24h.note)),
      h('h4', {}, 'Threat-intelligence feeds'), d.feeds.length ? table([{ label: 'Feed', key: 'k' }, { label: 'Indicators', render: (x) => num(x.indicators) }, { label: 'Age', render: (x) => uBadge(x.stale ? 'high' : 'ok', `${x.age_days} d` + (x.stale ? ' (stale)' : '')) }], d.feeds) : h('div', { class: 'muted small' }, 'No threat-intelligence feed is loaded: IOC matching cannot find anything.'),
      socScope(d));
  });
  if (can('admin')) { out.append(panel('so.audit', 'Audit history (administrators)', aud)); section(aud, () => api('/soc/audit' + qs(S.socQuery(f))), (d) => h('div', {}, h('p', { class: 'small muted' }, d.note), d.recent.length ? table([{ label: 'When', cls: 'nw', render: (x) => ftime(x.ts) }, { label: 'User', key: 'user' }, { label: 'Role', key: 'role' }, { label: 'Action', key: 'action' }, { label: 'Resource', key: 'resource' }, { label: 'Outcome', key: 'outcome' }], d.recent) : empty('No audited changes in this window.'), h('div', { class: 'small muted' }, d.scope_text))); }
}
function socCoverage(out) {
  const body = h('div', {}); out.append(panel('so.coverage', 'Telemetry coverage', body));
  section(body, () => api('/soc/coverage'), (d) => h('div', {}, h('p', { class: 'small muted' }, d.note), h('div', { class: 'small muted' }, 'Window: ' + d.window),
    h('h4', {}, 'Sources'), table([{ label: 'Source', cls: 'wide', render: (x) => h('b', {}, x.title) }, { label: 'State', cls: 'nw', render: (x) => { const s = S.dataStateOf(x.data_state); return uBadge(s[1], s[0], s[2]); } }, { label: 'Collected by', cls: 'wider', key: 'collected_by' }, { label: 'Limits', cls: 'wider', render: (x) => h('ul', { class: 'plain small' }, x.limits.map((l) => h('li', {}, l))) }, { label: 'To enable', cls: 'wide', key: 'enable' }], d.sources),
    h('h4', {}, 'Panels'), table([{ label: 'Panel', cls: 'wide', render: (x) => h('b', {}, x.title) }, { label: 'State', cls: 'nw', render: (x) => { const s = S.dataStateOf(x.data_state); return uBadge(s[1], s[0], s[2]); } }, { label: 'What it measures', cls: 'wider', key: 'measures' }, { label: 'Why it may need review', cls: 'wider', key: 'why' }], d.panels),
    h('div', { class: 'notice' }, h('b', {}, 'Not verifiable here: '), d.unverifiable.join(' '))));
}
/** the checked state of each service, from /admin/pipeline */
const serviceTable = (d) => table([{ label: 'Service', render: (x) => h('b', {}, x.name) }, { label: 'State', cls: 'nw', render: (x) => { const [label, tone] = serviceState(x.state); return h('span', { class: 'badge ' + tone }, label); } }, { label: 'How it was checked', cls: 'wide', key: 'how' }], serviceRows(d));
function dataHealthPage(f) {
  const out = h('div', { class: 'soc' }); const tab = ['summary', 'sources', 'coverage'].includes(f.tab) ? f.tab : 'summary';
  out.append(head('Data Health', 'Is data arriving, and what can the platform not see? Pages where missing data changes a result still warn you there.'));
  if (tab === 'sources') out.append(toolbar(f, { search: false, savedFilters: false }));
  out.append(tabsBar({ tab }, [['summary', 'Summary'], ['sources', 'Sources'], ['coverage', 'Coverage']]));
  if (tab === 'sources') socHealth(f, out);
  else if (tab === 'coverage') socCoverage(out);
  else {
    const box = h('div', {}); out.append(panel('dh.services', 'Pipeline services', box));
    section(box, () => api('/admin/pipeline'), (d) => h('div', {}, serviceTable(d),
      h('p', {}, h('b', {}, 'Newest event stored: '), ageAgo(d.lag && d.lag.lag_s)),
      h('p', { class: 'muted small' }, 'A service that is up does not mean every host is sending: see Sources.'),
      ME.permissions.includes('admin') ? h('a', { class: 'small', href: href('admin', { tab: 'pipeline' }) }, 'Ingest counters, row counts and dead letters (Administration) ›') : null));
    out.append(panel('dh.where', 'Where to check each kind of data', table([{ label: 'Check', cls: 'nw', render: (x) => h('a', { href: x[0] }, x[1]) }, { label: 'Question it answers', cls: 'wide', render: (x) => x[2] }], HEALTH_PAGES)));
  }
  return out;
}
function socPage(f) {
  const out = h('div', { class: 'soc' }); const tab = ['overview', 'signals'].includes(f.tab) ? f.tab : 'overview';
  const sev = h('select', { 'aria-label': 'Severity', onchange: (e) => setF({ severity: e.target.value }) }, [['', 'All severities'], ...S.SEVERITY_OPTIONS.map((x) => [x, x]), ['high,critical', 'high and critical']].map(([v, l]) => h('option', { value: v, selected: (f.severity || '') === v }, l)));
  const demo = h('select', { 'aria-label': 'Demo data', onchange: (e) => setF({ demo: e.target.value }) }, [['', 'Include demo data'], ['hide', 'Hide demo data'], ['only', 'Demo data only']].map(([v, l]) => h('option', { value: v, selected: (f.demo || '') === v }, l)));
  const trust = h('div', {});
  out.append(head('SOC overview', 'What needs attention, whether the data can be trusted, and where to look next. Review signals are observations, not proof of compromise.'),
    toolbar(f, { search: false, savedFilters: false, extra: [h('label', {}, 'Severity', sev), h('label', {}, 'Demo data', demo)] }), h('div', { class: 'small muted' }, S.SCOPE_NOTE), trust,
    purposeLinks([['Data health and coverage', href('data-health', { range: f.range, asset: f.asset })], ['Search and triage alerts', href('security-events', {})], ['Posture at a glance', href('overview')]]),
    tabsBar({ tab }, [['overview', 'Overview'], ['signals', 'Review signals']]));
  section(trust, () => api('/soc/coverage'), (d) => {
    const bad = d.sources.filter((s) => s.supported && s.data_state !== 'available'); const none = d.sources.filter((s) => !s.supported);
    return h('div', {}, d.ingestion.stale ? h('div', { class: 'notice state err', role: 'alert' }, h('b', {}, 'Ingestion looks stopped. '), `Newest stored event: ${S.lagText(d.ingestion.lag_min)} (threshold ${d.ingestion.stale_after_min} min). Panels below describe the past; a quiet panel does not mean safe.`) : null,
      h('div', { class: 'small muted' }, `${d.sources.filter((s) => s.data_state === 'available').length} source type(s) producing data, ${bad.length} collected but silent, ${none.length} not collected here (${none.map((x) => x.title.split(' (')[0]).join('; ')}). `, h('button', { class: 'lnk', onclick: () => setF({ tab: 'coverage' }) }, 'Details')));
  });
  if (tab === 'overview') socOverview(f, out); else socSignals(f, out);
  return out;
}

// ------------------------------------------------------------------ System Logs (docs/system-logs.md)
// Operating-system log records plus, always next to them, whether each host is actually collecting them. Read-only: nothing here acts on a host.
// An empty table is never presented as "healthy": the collection state decides what an empty result means (see L.resultState).
const utcText = (t) => (t ? String(t).slice(0, 23) + ' UTC' : '');
const slStatus = (st, title) => { const [label, tone, meaning] = L.statusInfo(st); return uBadge(tone, label, title || meaning); };
const slLevel = (r) => { const n = r.level_name; const tone = r.level <= 3 ? 'high' : r.level === 4 ? 'medium' : 'low'; return h('span', { class: 'badge b-' + (n === 'unknown' ? 'low' : tone), title: n === 'unknown' ? 'The source did not state a severity' : 'syslog severity ' + r.level }, n); };
function slCoverage(f, out) {
  const body = h('div', {}); let showAll = false;
  out.append(panel('sl.coverage', 'Collection coverage and freshness', body));
  section(body, () => api('/syslogs/coverage' + qs({ asset: f.asset, os: f.os, demo: f.demo })), (d) => {
    const box = h('div', {});
    const draw = () => {
      const { shown, hidden } = L.splitHosts(d.hosts, showAll); const bad = d.summary.hosts - (d.summary.by_status.healthy || 0);
      put(box, h('div', { class: 'notice' + (bad || !d.summary.hosts ? ' state err' : ''), role: bad || !d.summary.hosts ? 'status' : null }, h('b', {}, L.coverageHeadline(d.summary)),
        d.summary.rejected_24h ? h('div', { class: 'small' }, `${num(d.summary.rejected_24h)} record(s) were rejected by the pipeline in the last 24 hours (see `, h('a', { href: '#/admin?tab=pipeline' }, 'Administration › Pipeline'), ').') : null,
        d.summary.parse_failures ? h('div', { class: 'small' }, `${num(d.summary.parse_failures)} record(s) could not be fully parsed by agents (they are kept; the collection time is used where no time was readable).`) : null),
      shown.length ? table([
        { label: 'Host', render: (x) => h('button', { class: 'lnk', title: 'Show only this host\'s records', onclick: () => setF({ asset: x.asset_id }) }, x.hostname) },
        { label: 'OS', render: (x) => L.osLabel(x.os) }, { label: 'State', render: (x) => slStatus(x.status) },
        { label: 'Sources (state, freshness)', render: (x) => (x.sources.length ? h('div', { class: 'chips' }, x.sources.map((s) => h('span', { class: 'chip', title: [L.statusInfo(s.status)[2], s.detail, s.channel, L.freshness(s), s.parse_failures ? `${s.parse_failures} parse failure(s)` : '', s.ts_fallback_24h ? `${s.ts_fallback_24h} record(s) with no usable source time` : ''].filter(Boolean).join(' · ') },
          h('b', {}, L.sourceLabel(s.category) + (s.id.startsWith('file:') ? ' (' + s.id.slice(5).split('/').pop() + ')' : '')), ' ', slStatus(s.status), ' ', h('span', { class: 'muted small' }, L.freshness(s))))) : h('span', { class: 'muted small' }, 'no source reported')) },
        { label: 'Last agent heartbeat', render: (x) => h('span', { class: x.heartbeat_age_min != null && x.heartbeat_age_min > d.thresholds.heartbeat_stale_min ? 'sev-high-text' : '' }, x.heartbeat_age_min == null ? 'never' : L.ageText(x.heartbeat_age_min)) },
        { label: 'Rejected 24 h', render: (x) => (x.rejected_24h ? h('b', {}, String(x.rejected_24h)) : '0') }], shown) : h('div', { class: 'muted small' }, d.summary.hosts ? 'Every host in scope reports every source healthy.' : 'No host has reported system-log collection yet. Install or upgrade the agent (docs/system-logs.md) and check that it can read the sources listed under "What is collected".'),
      hidden ? h('button', { class: 'lnk small', onclick: () => { showAll = true; draw(); } }, `Show the ${hidden} healthy host(s)`) : (showAll && d.summary.hosts > bad ? h('button', { class: 'lnk small', onclick: () => { showAll = false; draw(); } }, 'Show only hosts that need attention') : null),
      h('div', { class: 'small muted' }, `"Healthy" is what the agent reports, not an independent check. A source counts as stale when its agent has not reported on it for ${d.thresholds.poll_stale_min} min; lagging when, for records stored in the last ${d.thresholds.lag_window_min || 1440} min, the 95th-percentile delay between an event and its storage exceeds ${L.lagSeconds(d.thresholds.lag_warn_s)}.`));
    };
    draw(); return box;
  });
}
function slConfig(out) {
  const body = h('div', {});
  out.append(h('details', { class: 'panel', style: { marginTop: '12px' } }, h('summary', {}, h('b', {}, 'What is collected, how to enable it, what it needs')), body));
  section(body, () => api('/syslogs/meta'), (m) => h('div', {}, h('p', { class: 'small muted' }, `Records are kept ${m.retention_days} days (SYSLOG_RETENTION_DAYS). ${L.SEARCH_NOTE} Times are stored in UTC and shown in the console's display time zone; the detail view shows both.`),
    m.platforms.map((p) => h('div', {}, h('h4', {}, p.title), table([{ label: 'Source', render: (s) => h('b', {}, s.title) }, { label: 'How', key: 'how' }, { label: 'Default', key: 'default' }, { label: 'Enable / change', key: 'enable' }, { label: 'Agent needs', key: 'permission' }, { label: 'Limits', render: (s) => h('ul', { class: 'plain small' }, s.limits.map((l) => h('li', {}, l))) }], p.sources))),
    h('h4', {}, 'Not collected'), h('ul', { class: 'plain small' }, m.not_collected.map((x) => h('li', {}, x))),
    h('div', { class: 'notice' }, h('b', {}, 'Not verifiable here: '), m.unverifiable.join(' '))));
}
// one system log record as a full page. The raw record keeps its own rule: only roles with raw_logs receive it, and each view of it is audited by the API.
function syslogEventPage(f) {
  const id = String(f.id || ''); const back = EV.backTarget(f);
  const listFilters = Object.fromEntries(new URLSearchParams((EV.safeBack(f.back).split('?')[1]) || ''));
  const out = h('div', { class: 'ev-page' }); const actions = h('div', { class: 'row ev-actions' });
  out.append(h('div', { class: 'ev-nav' }, h('a', { class: 'ev-back', href: back.href }, '‹ ' + back.label), back.restored ? h('span', { class: 'muted small' }, 'Your filters, sort order and page are kept.') : null),
    head('System log record', 'One operating-system log record as stored. Nothing on this page acts on a host.', actions));
  const body = h('div', {}); out.append(body);
  if (!id) { body.append(empty('No record was named in this link.', h('a', { href: back.href }, back.label))); return out; }
  section(body, () => api('/syslogs/doc' + qs({ id })), (d) => {
    const r = d.doc; const pv = L.pivots(r, listFilters); const rd = d.readable || { text: r.message || '', note: '', warnings: [] }; const json = JSON.stringify(r, null, 2);
    put(actions, h('button', { type: 'button', onclick: () => copyText(location.origin + location.pathname + EV.permalink('syslogs', id), 'Link to this record copied') }, 'Copy link'),
      h('button', { type: 'button', onclick: () => copyText(json, 'JSON copied') }, 'Copy JSON'), h('button', { type: 'button', onclick: downloadRecord('/syslogs/export', { id }) }, 'Download JSON'));
    const lagS = r.ts && r.ingest_ts ? Math.max(0, Math.round((Date.parse(String(r.ingest_ts).replace(' ', 'T') + 'Z') - Date.parse(String(r.ts).replace(' ', 'T') + 'Z')) / 1000)) : null;
    const offset = r.tz_offset_min == null ? '' : `UTC${r.tz_offset_min >= 0 ? '+' : '-'}${String(Math.floor(Math.abs(r.tz_offset_min) / 60)).padStart(2, '0')}:${String(Math.abs(r.tz_offset_min) % 60).padStart(2, '0')}`;
    const block = (title, ...kids) => h('section', { class: 'panel' }, h('h3', {}, h('span', {}, title)), h('div', {}, ...kids));
    const rows = (pairs) => h('dl', { class: 'kv' }, pairs.flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v === '' || v === null || v === undefined ? missing() : v)]));
    const alertRow = (a) => h('li', {}, levelBadge(a.level), ' ', h('button', { class: 'lnk', onclick: () => alertDrawer(a.alert_id) }, a.description || a.rule_id), ' ', h('span', { class: 'muted small' }, ftime(a.ts)));
    const pivot = (text, link_) => h('a', { class: 'btn', href: link_ }, text);
    return h('div', {},
      h('section', { class: 'panel ev-summary' }, h('div', {}, h('div', { class: 'ev-title' }, short(rd.text.split('\n')[0], 240) || 'No readable message'),
        h('div', { class: 'row' }, slLevel(r), demoTag(r), h('span', { class: 'nowrap' }, ftimeFull(r.ts)), ent('host', r.asset_id, r.hostname || r.asset_id), h('span', { class: 'tag' }, L.sourceLabel(r.source)), r.event_code ? h('span', { class: 'tag' }, 'event ' + r.event_code) : null))),
      L.timeNote(r) ? h('div', { class: 'notice' }, L.timeNote(r)) : null, r.truncated ? h('div', { class: 'notice' }, 'This record was longer than the agent keeps; the end of the message is cut off.') : null,
      block('Readable message', h('div', { class: 'ev-message' }, rd.text), rd.note ? h('div', { class: 'muted small' }, rd.note) : null, (rd.warnings || []).map((w) => h('div', { class: 'cond-warn' }, w)),
        r.message && r.message !== rd.text ? h('details', {}, h('summary', {}, 'Stored message field, exactly as saved'), pre(String(r.message))) : null),
      h('div', { class: 'ev-grid' },
        block('Record details', rows([['Time', ftimeFull(r.ts)], ['Time (UTC)', utcText(r.ts)], ['Source clock offset', offset], ['Collected by the agent', ftimeFull(r.collected_ts)], ['Stored', ftimeFull(r.ingest_ts)], ['Delay (event to stored)', lagS === null ? '' : L.lagSeconds(lagS)], ['Original record reference', r.raw_ref], ['Record ID', r.event_id]])),
        block('Host and source', rows([['Host', ent('host', r.asset_id, r.hostname || r.asset_id)], ['OS', L.osLabel(r.os)], ['Source', L.sourceLabel(r.source)], ['Channel', r.channel], ['Unit', r.unit]])),
        block('Severity and detection', rows([['Level', r.level_name === 'unknown' ? 'not stated by the source' : r.level_name], ['Event id', r.event_code], ['Detection', r.rule_id ? `${r.rule_id} (level ${r.severity})` : 'no rule matched']])),
        block('Source data', rows([['User', r.user ? ent('user', r.user) : ''], ['Process', r.process ? `${r.process}${r.pid ? '[' + r.pid + ']' : ''}` : ''], ['Source IP', r.src_ip ? ent('ip', r.src_ip) : '']]))),
      block('Raw record', r.raw_hidden ? h('div', { class: 'notice' }, L.RAW_NOTE) : h('div', {}, pre(r.raw || ''), h('div', { class: 'small muted' }, 'Secrets matching known patterns are masked before storage. ' + L.RAW_NOTE))),
      block('All fields (JSON)', h('details', {}, h('summary', {}, 'Show the record as returned to your role'), pre(json))),
      block('Pivot', h('div', { class: 'row' }, pivot('Host view', pv.host), pivot('Alerts on this host around then', pv.alerts), pivot('More from this host', pv.sameHost), pivot('Threat Hunting', pv.hunt))),
      block('Related alerts', d.related.linked_alerts.length ? h('div', {}, h('div', { class: 'small muted' }, 'Raised from this record:'), h('ul', { class: 'plain' }, d.related.linked_alerts.map(alertRow))) : h('div', { class: 'muted small' }, 'No alert was raised from this record.'),
        d.related.nearby_alerts.length ? h('div', {}, h('div', { class: 'small muted' }, `Other alerts on this host within ${d.related.nearby_window_min} min:`), h('ul', { class: 'plain' }, d.related.nearby_alerts.map(alertRow))) : null),
      block('Incidents', d.related.incidents === null ? h('div', { class: 'muted small' }, d.related.incidents_note) : d.related.incidents.length ? h('ul', { class: 'plain' }, d.related.incidents.map((i) => h('li', {}, sevBadge(i.severity), ' ', h('a', { href: href('incidents', { status: 'all', range: '90d', open: i.incident_id }) }, i.title)))) : h('div', { class: 'muted small' }, 'No incident includes the alerts above.'),
        h('div', { class: 'small muted' }, d.note)));
  }, undefined, 'Loading the system log record…');
  return out;
}
function slResults(f, out) {
  const body = h('div', {});
  out.append(panel('sl.results', 'System log records', body));
  section(body, () => api('/syslogs' + qs({ ...L.pageQuery(f), asof: f.asof })).then((d) => { noteWindow(d.range && d.range.to); setTimeout(restorePosition, 0); return d; }), (d) => {
    const rs = L.resultState(d); const c = d.coverage;
    const lead = [h('div', { class: 'small muted' }, h('b', {}, 'Window and scope: '), d.scope),
      rs.kind === 'results' && c && c.hosts_not_healthy ? h('div', { class: 'notice' }, `${c.hosts_not_healthy} of ${c.hosts} host(s) are not fully collecting, so these results may be incomplete for them. See the coverage panel above.`) : null,
      d.coverage_error ? h('div', { class: 'notice state err', role: 'alert' }, d.coverage_error) : null];
    if (rs.kind !== 'results') return h('div', {}, lead, h('div', { class: 'notice' + (L.stateTone(rs.kind) === 'ok' ? '' : ' state err'), role: 'status' }, h('b', {}, rs.kind === 'genuine_absence' ? 'No matching records. ' : 'No records, and that is not a clean bill of health. '), rs.text),
      f.q || f.user || f.event_id || f.level || f.source || f.os ? h('button', { class: 'lnk', onclick: () => setF({ q: '', user: '', event_id: '', level: '', source: '', os: '' }) }, 'Clear the filters') : null);
    return h('div', {}, lead, fitTable([
      fit('ts', { label: 'Time', keep: true, sort: 'ts', render: (r) => h('span', { title: ftimeFull(r.ts) + ' · stored as ' + utcText(r.ts) + (L.timeNote(r) ? ' · ' + L.timeNote(r) : '') }, ftime(r.ts), L.timeNote(r) ? h('span', { class: 'muted' }, ' *') : '') }),
      fit('hostname', { label: 'Host', prio: 1, render: (r) => h('button', { class: 'lnk', onclick: (e) => { e.stopPropagation(); setF({ asset: r.asset_id }); } }, r.hostname || r.asset_id) }),
      { key: 'os', w: 80, prio: 5, label: 'OS', render: (r) => L.osLabel(r.os) }, { key: 'source', w: 170, prio: 3, label: 'Source / channel', render: (r) => h('span', { title: r.channel }, L.sourceLabel(r.source), h('span', { class: 'muted small' }, ' ' + String(r.channel || '').split('/').pop().slice(0, 40))) },
      { key: 'level', w: 92, keep: true, label: 'Level', render: slLevel }, { key: 'code', w: 90, prio: 6, label: 'Event id', render: (r) => r.event_code || h('span', { class: 'dim' }, '—') }, { key: 'user', w: 130, prio: 4, label: 'User', render: (r) => r.user || h('span', { class: 'dim' }, '—') },
      fit('message', { label: 'Log message', flex: true, render: (r) => eventLink('syslogs', r.event_id, messageDom(r, null, 'msg'), { class: 'ev-msg-link' }) })], d.rows, { onRow: (r) => openEvent('syslogs', r.event_id), sort: { col: 'ts', dir: f.order === 'asc' ? 'asc' : 'desc' }, onSort: () => setF({ order: f.order === 'asc' ? '' : 'asc' }), rowClass: (r) => (r.severity >= 10 ? 'sev-high' : '') }),
    pager(d.total, d.limit, d.offset, (o) => setF({ offset: o }), (n) => setF({ limit: String(n) })),
    d.total_capped ? h('div', { class: 'small muted' }, 'More than 10,000 records match. Only the first 10,000 can be paged through: narrow the time range or add a filter.') : null,
    d.rows.some((r) => r.ts_source !== 'original') ? h('div', { class: 'small muted' }, '* The collection time is shown because the source gave no usable time.') : null);
  });
}
function syslogsPage(f) {
  const out = h('div', {});
  const sel = (label, key, opts) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => setF({ [key]: e.target.value }) }, opts.map(([v, l]) => h('option', { value: v, selected: (f[key] || '') === v }, l))));
  const txt = (label, key, ph, ok) => h('label', {}, label, h('input', { value: f[key] || '', placeholder: ph, 'aria-label': label, style: { width: '110px' }, onchange: (e) => { const v = e.target.value.trim(); if (v && ok && !ok.test(v)) { toast(`${label}: letters, digits, dot, dash and underscore only`); return; } setF({ [key]: v }); } }));
  const extra = [sel('OS', 'os', L.OS_OPTIONS), sel('Source', 'source', [['', 'Any source'], ...Object.entries(L.SOURCE_LABEL)]), sel('Level', 'level', L.LEVEL_OPTIONS), txt('Event id', 'event_id', 'e.g. 4625', /^[A-Za-z0-9._-]{1,32}$/), txt('User', 'user', 'exact name')];
  out.append(head('System logs', 'Operating-system log records from Windows (System, Security), Linux (journald, syslog, auth) and macOS (unified log), next to whether each host is really collecting them. Nothing here acts on a host.'),
    toolbar(f, { savedFilters: false, extra, searchHint: 'Search message text…' }));
  slCoverage(f, out); slResults(f, out); slConfig(out);
  out.append(h('div', { class: 'small muted' }, L.NOT_PROOF));
  return out;
}

// ------------------------------------------------------------------ router
// ------------------------------------------------------------------ panels as full pages: the SAME builder as the drawer renders into the page (#/open?panel=alert&id=...)
const PANEL_PAGES = {
  alert: ['Alert', 'security-events', alertDrawer], investigation: ['Investigation', 'security-events', investigationDrawer], 'ai-group': ['AI analysis of an alert group', 'ai', (id) => aiAnalysisDrawer({ anchor_alert_id: id })],
  'ai-detection': ['AI finding', 'ai', (id) => detectionDrawer(id)], finding: ['Vulnerability finding', 'vulnerabilities', vulnDrawer], 'k8s-audit': ['Kubernetes audit event', 'kubernetes', k8sAuditDrawer], ueba: ['UEBA finding', 'ueba', uebaDrawer],
};
function panelPage(f) {
  const def = PANEL_PAGES[f.panel]; const id = String(f.id || '').slice(0, 200);
  if (!def || !id) return h('div', {}, head('Panel', 'This panel address is not valid.'), empty('Unknown panel or missing id.', 'Open it from the page that lists it.'));
  const holder = h('div', { class: 'panel-page' }); pageMode(holder);
  setTimeout(() => def[2](id), 0);
  return h('div', {}, head(def[0], 'Opened as a full page. The same content is available as a quick preview from its list.'), h('p', {}, h('a', { href: href(def[1], {}), onclick: (e) => { if (history.length > 1) { e.preventDefault(); history.back(); } } }, '← Back')), h('div', { class: 'panel' }, h('div', {}, holder)));
}
const ECS_UI = { setF, header: head };
const BLAST_UI = { setF, href, header: head };
const RC_UI = { can, render: () => render() };
const PROC_UI = { setF, go, header: head, eventLink: (id, text) => eventLink('events', id, text) };
const TRK_UI = { setF, href, can, go, header: head, me: () => (ME && ME.user) || '', openAlert: (id) => alertDrawer(id) };
const INV_UI = { setF, header: head, statusBadge: (s) => statusBadge(s), sevBadge: (s) => sevBadge(s), levelBadge: (n) => levelBadge(Number(n)) };
const PAGES = { event: eventPage, incident: (f) => incidentInvestigation(f, INV_UI), open: panelPage, blast: (f) => blastPage(f, BLAST_UI), 'data-health': dataHealthPage, response: responsePage, remediation: (f) => remediationPage(f, { setF, href, header: head }), package: packagePage, discover, ueba: uebaPage, tracker: (f) => trackerPage(f, TRK_UI), processes: (f) => processesPage(f, PROC_UI), process: (f) => processTreePage(f, PROC_UI), ecs: (f) => ecsPage(f, ECS_UI), soc: socPage, syslogs: syslogsPage, mitre, compliance, sca, 'config-risk': (f) => cfgRiskPage(f, { setF, href, header: head }), malware, hygiene, rules, ports, overview, 'security-events': securityEvents, 'threat-intel': threatIntel, fim, vulnerabilities, containers, kubernetes, ai: aiPage, assets, admin , incidents: incidentsPage, reports: () => reportsPage(ME.user, head), recommendations: (f) => recommendationsPage(f, { setF, href, header: head }), owasp: (f) => owaspPage(f, { setF, href, header: head }) };
async function render() {
  closeDrawer(); pageMode(null); REFRESH.length = 0;
  if (!ME) return loginView();
  if (LG.mustChange(ME)) return forcedChangeView();                 // whatever the URL says, the only thing on offer is choosing a new password (the server refuses everything else anyway)
  const moved = movedRoute(cur().page, cur().f);
  if (moved) { history.replaceState(null, '', href(moved.page, moved.f)); }       // an old link or bookmark: show the new place without adding a history step
  const { page, f } = cur(); const fn = PAGES[page] || overview;
  if (page === 'admin' && !ME.permissions.includes('admin')) return shell(empty('Administrator role required.'));
  document.title = `${page === 'open' && PANEL_PAGES[f.panel] ? PANEL_PAGES[f.panel][0] : LABELS[page] || (page === 'open' ? 'Panel' : 'Overview')} · ${LG.BRAND}`;      // each page has its own title, so the browser history and tabs say where you are
  shell(fn(f));
}
async function boot() {
  try { ME = await api('/auth/me'); } catch { ME = null; return render(); }
  if (LG.mustChange(ME)) return render();                            // no panels, no assets: nothing else may be loaded before the password is changed
  try { setPanels(await api('/meta/panels')); } catch { /* info popovers optional */ }
  try { ASSETS = (await api('/meta/assets')).rows; } catch { ASSETS = []; }
  render();
}
window.addEventListener('hashchange', render);
window.addEventListener('siem-unauth', () => { ME = null; render(); });
window.addEventListener('siem-pwchange', () => { if (ME && !LG.mustChange(ME)) { ME = { ...ME, must_change_password: true }; render(); } });      // another tab (or a reset) made the server say so
boot();
