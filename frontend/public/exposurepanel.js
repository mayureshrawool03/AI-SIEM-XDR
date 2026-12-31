// Potential exposure if a host were compromised: what the platform has OBSERVED around one machine (who it talks to, what it offers to the network, which accounts run on it), with the evidence behind every row.
// It is an exposure analysis, not a finding that the host is compromised; compromise evidence (alerts, analyst conclusion) is shown separately. Loading always ends: every request has a time limit, can be
// cancelled (and is cancelled when you leave the page), partial data is drawn with the failed sources named, and an error offers a retry. The logic that needs no DOM is in exposure.js (tested).
import { h, svg, empty, table, apiBounded, navigationSignal, ftime } from './lib.js';
import { failureOf } from './bounded.js';
import * as X from './exposure.js';
import * as G from './blastgraph.js';
import { shape, icon } from './blastpanel.js';
import * as B from './blast.js';

const badge = (cls, text, title) => h('span', { class: 'badge ' + cls, title: title || null }, text);
const muted = (t) => h('div', { class: 'muted small' }, t);
const when = (iso) => (iso ? String(iso).replace('T', ' ').replace(/\.\d+Z?$/, '').replace('Z', '') + ' UTC' : 'not recorded');
const short = (s, n) => (String(s).length > n ? String(s).slice(0, n - 1) + '…' : String(s));
const LOAD_MS = 30000;                          // the whole analysis is read in parallel on the server; if it has not answered by now, say so
const COMPROMISE_TONE = { confirmed: 'b-critical', indicators: 'b-high', none: 'b-muted', ruled_out: 'b-ok', unavailable: 'b-high', not_assessed: 'b-muted' };
const COMPROMISE_LABEL = { confirmed: 'Analyst confirmed an attack', indicators: 'Alerts name this host (not proof)', none: 'No compromise evidence found', ruled_out: 'Analyst ruled out an attack', unavailable: 'Could not be read', not_assessed: 'Not assessed (no incident)' };

/** host: asset id; ctx: { incident, c: filters (exposure.js filtersOf), setF(patch), addressOf?(params) } */
export function exposureView(host, ctx) {
  const root = h('div', { class: 'exp' }); const body = h('div', {}); const c = ctx.c || X.filtersOf({});
  root.append(h('div', { class: 'notice exp-banner', role: 'status', style: { borderLeftColor: 'var(--accent)' } }, h('b', {}, X.SCENARIO + '. '), 'What this machine could expose if an attacker took it over, from evidence the platform has observed. It does not show that this host is compromised, and an observed connection does not show that anything else could be reached.'), body);
  let ctl = null; let limit = c.limit || 200; let ticker = null; let data = null;
  const stop = () => { clearInterval(ticker); ticker = null; };
  const failure = (e) => { const f = failureOf(e); body.replaceChildren(h('div', { class: 'panel exp-fail', role: 'alert' }, h('h3', {}, f.title), h('p', {}, f.text), f.retry ? h('p', { class: 'row' }, h('button', { class: 'primary', onclick: () => load() }, 'Try again')) : null,
    muted('No exposure is shown because none could be read. That is not evidence that there is none.'))); };
  async function load() {
    if (ctl) ctl.abort(); ctl = new AbortController(); const mine = ctl; const leave = navigationSignal(); leave.addEventListener('abort', () => mine.abort(), { once: true });
    let t = 0; const line = h('span', {}, '0 s');
    body.replaceChildren(h('div', { class: 'panel exp-loading', role: 'status', 'aria-live': 'polite' }, h('div', { class: 'loading' }, h('div', { class: 'skel', 'aria-hidden': 'true' }), h('div', {}, 'Reading exposure evidence: connections, listeners, processes and the host inventory… ', line)),
      h('p', { class: 'row' }, h('button', { onclick: () => { mine.abort(); } }, 'Cancel'), muted(` Each source is read separately and stops after about ${Math.round(LOAD_MS / 1000 / 3)} s; the whole page stops after ${Math.round(LOAD_MS / 1000)} s.`))));
    stop(); ticker = setInterval(() => { t++; line.textContent = `${t} s`; }, 1000);
    try {
      const d = await apiBounded(`/exposure/host?asset=${encodeURIComponent(host)}&range=${c.range}&limit=${limit}${ctx.incident ? '&incident=' + encodeURIComponent(ctx.incident) : ''}`, { timeoutMs: LOAD_MS, signal: mine.signal });
      stop(); if (mine !== ctl) return; data = d; render(d);
    } catch (e) { stop(); if (mine !== ctl) return; if (e.kind === 'cancelled' && leave.aborted) return; failure(e); }
  }
  function render(d) {
    const state = { sel: '', hops: [], layKey: '', lay: null, tf: { k: 1, tx: 0, ty: 0 }, moved: false, pinned: new Map(), labels: true, kinds: new Set(X.KINDS.map((k) => k[0])), notice: '' };
    const parts = [];
    const pn = X.partialNotice(d); if (pn) parts.push(h('div', { class: 'notice ' + pn.tone, role: 'status' }, pn.text, h('button', { class: 'lnk', onclick: () => load() }, ' Read again')));
    parts.push(hostCard(d), compromiseCard(d), tiles(d, state), sourcesCard(d));
    const stage = h('div', { class: 'blast-stage exp-stage' }); const canvas = h('div', { class: 'blast-canvas', tabindex: '0', role: 'group', 'aria-label': 'Exposure graph. The selected host is in the centre. Tab to a node and press Enter to select it. Plus and minus zoom, 0 fits, Escape clears. The same information is in the table below the graph.' });
    const svgBox = h('div', { class: 'blast-svgbox' }); const detailBox = h('aside', { class: 'blast-detail panel', 'aria-label': 'Selected item' }); const chipsBox = h('div', { class: 'blast-ov blast-ov-tl' }); const toolsBox = h('div', { class: 'blast-ov blast-ov-tr', role: 'toolbar', 'aria-label': 'Graph controls' }); const statsBox = h('div', { class: 'blast-ov blast-ov-br', 'aria-hidden': 'true' });
    canvas.append(svgBox, chipsBox, toolsBox, statsBox); stage.append(canvas, detailBox);
    const tableBox = h('div', { class: 'panel' }); const hopBox = h('div', { class: 'blast-expansions' }); const live = h('div', { class: 'sr', role: 'status', 'aria-live': 'polite' });
    parts.push(stage, hopBox, tableBox, live, coverageCard(d));
    body.replaceChildren(...parts);
    const byId = new Map(d.items.map((i) => [i.id, i]));
    const size = () => { const r = svgBox.getBoundingClientRect(); return { w: r.width || 1000, h: r.height || 600 }; };
    const apply = () => { const vp = svgBox.querySelector('.blast-vp'); if (vp) vp.setAttribute('transform', `translate(${state.tf.tx.toFixed(1)},${state.tf.ty.toFixed(1)}) scale(${state.tf.k.toFixed(4)})`); };
    const fitView = () => { if (!state.lay) return; const s = size(); const stacked = typeof window.matchMedia === 'function' && window.matchMedia('(max-width: 760px)').matches; state.tf = G.fit(state.lay.bounds, s.w, s.h, stacked ? { top: 24, bottom: 24, left: 16, right: 16 } : { top: 70, bottom: 40, left: 24, right: 24 }); state.moved = false; apply(); };
    const rowsNow = () => X.rowsOf(d.items, { ...c, kind: '' }).filter((i) => state.kinds.has(i.kind) && (!c.kind || i.kind === c.kind));
    const select = (id, focus) => { state.sel = id; drawAll(); if (focus) { const el = svgBox.querySelector(`[data-item="${CSS.escape(id)}"]`); if (el) el.focus(); } };
    const zoomBy = (f) => { const s = size(); state.tf = G.zoomAt(state.tf, f, s.w / 2, s.h / 2); state.moved = true; apply(); };
    toolsBox.append(h('button', { class: 'blast-tool', type: 'button', 'aria-label': 'Zoom in', title: 'Zoom in', onclick: () => zoomBy(1.25) }, '+'), h('button', { class: 'blast-tool', type: 'button', 'aria-label': 'Zoom out', title: 'Zoom out', onclick: () => zoomBy(0.8) }, '−'),
      h('button', { class: 'blast-tool', type: 'button', 'aria-label': 'Fit the whole graph to the view', title: 'Fit the whole graph to the view', onclick: fitView }, 'Fit'),
      h('button', { class: 'blast-tool', type: 'button', 'aria-pressed': 'true', title: 'Show or hide names', onclick: (e) => { state.labels = !state.labels; e.currentTarget.setAttribute('aria-pressed', String(state.labels)); drawGraph(); } }, 'Names'),
      h('button', { class: 'blast-tool', type: 'button', 'aria-label': 'Read the evidence again', title: 'Read the evidence again', onclick: () => load() }, 'Refresh'));

    function drawChips() {
      chipsBox.replaceChildren(h('div', { class: 'blast-chips', role: 'group', 'aria-label': 'Show or hide kinds of item' }, X.KINDS.map(([k, label]) => { const total = d.by_kind[k] || 0; if (!total && k !== 'peer_host') return null; const on = state.kinds.has(k);
        return h('button', { type: 'button', class: 'blast-chip ' + X.NODE_TYPE[k] + (on ? ' on' : ''), 'aria-pressed': String(on), title: `${label}: ${total}`, onclick: () => { if (on && state.kinds.size === 1) return; on ? state.kinds.delete(k) : state.kinds.add(k); drawAll(); } },
          svg('svg', { width: 16, height: 16, viewBox: '0 0 24 24', 'aria-hidden': 'true' }, svg('path', { d: B.ICONS[X.NODE_TYPE[k]] || '', class: 'blast-icon ' + X.NODE_TYPE[k] })), h('span', { class: 'blast-chip-n' }, String(total)), ' ', label); }).filter(Boolean)));
    }
    function drawGraph() {
      const items = rowsNow(); const g = X.graphOf(d, items, { limit: 30, hop: state.hops.flatMap((x) => x.nodes) }); const centre = X.centreId(d);
      const key = g.nodes.map((n) => n.id).sort().join(',') + '|' + g.edges.length; if (key !== state.layKey) { state.layKey = key; state.lay = X.columnLayout(g.nodes, { pinned: state.pinned, edges: g.edges }); if (!state.moved) setTimeout(fitView, 0); }
      const pos = state.lay.pos; const rad = new Map(g.nodes.map((n) => [n.id, G.radius(n)])); const byNode = new Map(g.nodes.map((n) => [n.id, n]));
      const root = svg('svg', { class: 'blast-svg', role: 'presentation', width: '100%', height: '100%' }); const defs = svg('defs', {});
      for (const [name, cls] of [['observed', 'observed'], ['hollow', 'hollow']]) defs.append(svg('marker', { id: 'xm-' + name, viewBox: '0 0 10 10', refX: '8', refY: '5', markerWidth: '8', markerHeight: '8', orient: 'auto-start-reverse', class: 'blast-arrow ' + cls }, svg('path', { d: 'M1,1 L9,5 L1,9 Z' })));
      root.append(defs, svg('rect', { class: 'blast-bg', x: '-100000', y: '-100000', width: '200000', height: '200000' })); const vp = svg('g', { class: 'blast-vp' }); const gE = svg('g', { 'aria-hidden': 'true' }); const gN = svg('g', {}); vp.append(gE, gN); root.append(vp);
      const selNode = state.sel ? g.nodes.find((n) => n.item === state.sel || n.id === state.sel) : null; const around = selNode ? new Set([selNode.id, ...g.edges.filter((e) => e.from === selNode.id || e.to === selNode.id).flatMap((e) => [e.from, e.to])]) : null;
      const curve = G.curveIndex(g.edges); const edgeEls = new Map();
      for (const e of g.edges) {
        const a = pos.get(e.from); const b = pos.get(e.to); if (!a || !b) continue; const ar = G.arrowOf(e); const geo = G.edgeGeometry(a, b, rad.get(e.from), rad.get(e.to), { curve: curve.get(e.id) || 0, arrow: ar.head }); const on = selNode && (e.from === selNode.id || e.to === selNode.id);
        const line = svg('path', { d: geo.d, class: `blast-edge ${e.indirect ? 'indirect' : 'observed'}${on ? ' on' : ''}${around && !on ? ' dim' : ''}`, 'marker-end': ar.head ? `url(#xm-${ar.hollow ? 'hollow' : 'observed'})` : null });
        const hit = svg('path', { d: geo.d, class: 'blast-edge-hit', onclick: (ev) => { ev.stopPropagation(); if (e.item) select(e.item); } }); hit.append(svg('title', {}, `${byNode.get(e.from).label} → ${byNode.get(e.to).label}: ${e.label}${e.indirect ? ' (indirect: from that host\'s own records)' : ''}`));
        gE.append(line, hit); edgeEls.set(e.id, { line, hit, e, label: X.edgeLabelShown(e, { edgeCount: g.edges.length, selected: on }) && (state.labels || on) ? svg('text', { x: geo.mid.x, y: geo.mid.y - 4, class: 'blast-elabel' + (around && !on ? ' dim' : ''), 'text-anchor': 'middle' }, e.label) : null }); if (edgeEls.get(e.id).label) gE.append(edgeEls.get(e.id).label);
      }
      const redrawEdges = (id) => { for (const [, x] of edgeEls) { if (x.e.from !== id && x.e.to !== id) continue; const a = pos.get(x.e.from); const b = pos.get(x.e.to); const ar = G.arrowOf(x.e); const geo = G.edgeGeometry(a, b, rad.get(x.e.from), rad.get(x.e.to), { curve: curve.get(x.e.id) || 0, arrow: ar.head }); x.line.setAttribute('d', geo.d); x.hit.setAttribute('d', geo.d); if (x.label) { x.label.setAttribute('x', geo.mid.x); x.label.setAttribute('y', geo.mid.y - 4); } } };
      const order = g.nodes.slice().sort((a, b) => pos.get(a.id).x - pos.get(b.id).x).map((n) => n.id);
      for (const n of g.nodes) {
        const p = pos.get(n.id); const r = rad.get(n.id); const k = r / 14; const isSel = selNode && selNode.id === n.id; const dim = around && !around.has(n.id);
        const g2 = svg('g', { class: `blast-node ${n.type}${n.fact === 'inferred' ? ' inferred' : ''}${n.indirect ? ' expanded' : ''}${isSel ? ' selected' : ''}${dim ? ' dim' : ''}`, transform: `translate(${p.x.toFixed(1)},${p.y.toFixed(1)})`, 'data-item': n.item || n.id, tabindex: '0', role: 'button', 'aria-pressed': String(!!isSel),
          'aria-label': `${n.type_label || n.type} ${n.label}${n.center ? ', the selected host, centre of this view' : ''}${n.indirect ? `, indirect: seen in the records of ${n.via}` : ''}${n.fact === 'inferred' ? ', identified by an inventory address match' : ''}` });
        g2.append(shape(n.type, 0, 0, k, 'blast-shape ' + n.type + (n.center ? ' center' : '')), icon(n.type, 0, 0, Math.max(0.5, k * 0.58)), svg('title', {}, `${n.type_label || n.type}: ${n.label}`));
        if (state.labels || n.center || isSel || (around && around.has(n.id))) { const side = p.x < 0 ? -1 : 1;           // the name sits on the side away from the host, where no line runs
          g2.append(svg('text', n.center ? { x: 0, y: r + 18, 'text-anchor': 'middle', class: 'blast-label blast-inc' } : { x: side * (r + 8), y: 4.5, 'text-anchor': side < 0 ? 'end' : 'start', class: 'blast-label exp-label' }, short(n.label, n.center ? 40 : 28))); }
        let drag = null;
        g2.addEventListener('pointerdown', (ev) => { if (ev.button !== 0) return; ev.stopPropagation(); drag = { x: ev.clientX, y: ev.clientY, ox: p.x, oy: p.y, moved: false }; g2.setPointerCapture(ev.pointerId); });
        g2.addEventListener('pointermove', (ev) => { if (!drag) return; const dx = ev.clientX - drag.x; const dy = ev.clientY - drag.y; if (!drag.moved && Math.hypot(dx, dy) < 4) return; drag.moved = true; p.x = drag.ox + dx / state.tf.k; p.y = drag.oy + dy / state.tf.k; state.pinned.set(n.id, { x: p.x, y: p.y }); g2.setAttribute('transform', `translate(${p.x.toFixed(1)},${p.y.toFixed(1)})`); redrawEdges(n.id); });
        g2.addEventListener('pointerup', (ev) => { if (!drag) return; const moved = drag.moved; drag = null; try { g2.releasePointerCapture(ev.pointerId); } catch { /* released */ } if (!moved) select(n.center ? '' : (n.item || ''), false); });
        g2.addEventListener('keydown', (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); select(n.center ? '' : (n.item || ''), true); } else if (ev.key === 'Escape') select('', false);
          else if (['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp'].includes(ev.key)) { ev.preventDefault(); const nx = B.neighbour(order, n.id, ['ArrowRight', 'ArrowDown'].includes(ev.key) ? 1 : -1); const el = nx && gN.querySelector(`[data-item="${CSS.escape((byNode.get(nx) || {}).item || nx)}"]`); if (el) el.focus(); } });
        gN.append(g2);
      }
      let pan = null; root.addEventListener('pointerdown', (ev) => { if (ev.target.closest && ev.target.closest('.blast-node,.blast-edge-hit')) return; pan = { x: ev.clientX, y: ev.clientY, tx: state.tf.tx, ty: state.tf.ty, moved: false }; root.setPointerCapture(ev.pointerId); svgBox.classList.add('panning'); });
      root.addEventListener('pointermove', (ev) => { if (!pan) return; const dx = ev.clientX - pan.x; const dy = ev.clientY - pan.y; if (Math.hypot(dx, dy) > 3) pan.moved = true; state.tf = { ...state.tf, tx: pan.tx + dx, ty: pan.ty + dy }; state.moved = true; apply(); });
      root.addEventListener('pointerup', (ev) => { if (!pan) return; const moved = pan.moved; pan = null; svgBox.classList.remove('panning'); try { root.releasePointerCapture(ev.pointerId); } catch { /* released */ } if (!moved && state.sel) select('', false); });
      root.addEventListener('wheel', (ev) => { ev.preventDefault(); const r = svgBox.getBoundingClientRect(); state.tf = G.zoomAt(state.tf, ev.deltaY < 0 ? 1.12 : 1 / 1.12, ev.clientX - r.left, ev.clientY - r.top); state.moved = true; apply(); }, { passive: false });
      root.addEventListener('dblclick', (ev) => { if (!(ev.target.closest && ev.target.closest('.blast-node'))) fitView(); });
      svgBox.replaceChildren(root); apply();
      const peers = g.nodes.filter((n) => !n.center).length;
      statsBox.replaceChildren(...[h('div', {}, `${peers} drawn · ${g.edges.length} line${g.edges.length === 1 ? '' : 's'}`), g.hidden.total ? h('div', { class: 'blast-warn' }, `${g.hidden.total} not drawn (graph limit 30): see the table`) : null, state.hops.length ? h('div', {}, `${state.hops.reduce((n, x) => n + x.nodes.length, 0)} indirect`) : null].filter(Boolean));
      live.textContent = `Showing ${peers} entities and ${g.edges.length} relationships${g.hidden.total ? `; ${g.hidden.total} more are in the table` : ''}.`;
    }
    function drawDetail() {
      const i = state.sel ? byId.get(state.sel) : null;
      if (!i) { detailBox.replaceChildren(h('h3', {}, d.host ? d.host.hostname : 'Selected host'), muted('The selected host, at the centre. Select an item in the graph or the table to see its evidence.'), h('dl', { class: 'kv' }, ...[['Operating system', d.host.os || 'not recorded'], ['Addresses', (d.host.ips || []).join(', ') || 'not recorded'], ['Criticality', d.host.criticality ? `${d.host.criticality}${d.host.environment ? ', ' + d.host.environment : ''} (set by an administrator)` : 'not set'],
        ['Last seen', `${when(d.host.last_seen)} (${d.host.freshness.text})`], ['Last heartbeat', `${when(d.host.last_heartbeat)} (${d.host.heartbeat.text})`], ['Agent', d.host.agent_version || 'not recorded']].flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])), h('p', {}, h('a', { href: X.safeHref(`#/assets?asset=${encodeURIComponent(d.host.asset_id)}`) || '#/assets', class: 'btn' }, 'Open host page'))); return; }
      const [ftone, flabel] = X.freshInfo(i.freshness.state); const wrap = h('div', {});
      wrap.append(h('h3', {}, i.entity.label), h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } }, badge('b-muted', X.KIND_SINGULAR[i.kind]), badge(i.basis === 'observed' ? 'b-ok' : 'b-medium', i.basis === 'observed' ? 'Observed' : 'Inferred'), badge(ftone, flabel), i.direction !== 'none' ? badge('b-info', i.direction) : null, i.indirect ? badge('b-muted', 'Indirect') : null),
        h('dl', { class: 'kv' }, X.detailOf(i).flatMap(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])));
      if (i.why.length) wrap.append(h('h4', {}, 'Why it may matter (only where evidence exists)'), h('ul', { class: 'plain' }, i.why.map((w) => h('li', {}, w.text))));
      wrap.append(h('h4', {}, 'Limits of this observation'), h('ul', { class: 'plain' }, i.limitations.map((x) => h('li', {}, x))));
      const links = [i.links.host ? h('a', { href: X.safeHref(i.links.host) || '#/assets', class: 'btn' }, 'Open host page') : null, i.links.port ? h('a', { href: X.safeHref(i.links.port) || '#/ports', class: 'btn' }, 'Open on the Ports page') : null,
        i.kind === 'peer_host' && !i.indirect ? h('button', { class: 'btn primary', type: 'button', disabled: state.hops.some((x) => x.peer === i.entity.id) ? 'disabled' : null, title: 'Read what this host was itself observed communicating with and add it as indirect (second-hop) nodes', onclick: () => expandPeer(i) }, state.hops.some((x) => x.peer === i.entity.id) ? 'Expanded' : 'What did this host communicate with?') : null].filter(Boolean);
      if (links.length) wrap.append(h('p', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, links));
      detailBox.replaceChildren(wrap);
    }
    async function expandPeer(i) {
      live.textContent = `Reading the records of ${i.entity.label}…`; const leave = navigationSignal();
      try { const pd = await apiBounded(`/exposure/host?asset=${encodeURIComponent(i.entity.asset_id)}&range=${c.range}&limit=60`, { timeoutMs: 20000, signal: leave });
        const nodes = X.hopFrom(i.entity.id, i.entity.label, pd, X.centreId(d)); state.hops.push({ peer: i.entity.id, nodes, partial: !!pd.partial }); d.summary.indirect_hosts = state.hops.reduce((n, x) => n + x.nodes.filter((y) => y.node.type === 'host').length, 0);
        live.textContent = nodes.length ? `Added ${nodes.length} indirect entities seen in the records of ${i.entity.label}.${pd.partial ? ' Some of its sources could not be read.' : ''}` : `${i.entity.label} has no recorded communication with other addresses in this window.`; drawAll(); }
      catch (e) { const f = failureOf(e); live.textContent = `Could not read ${i.entity.label}: ${f.text}`; }
    }
    function drawHops() { hopBox.replaceChildren(...state.hops.map((x, n) => h('span', { class: 'blast-exp' }, `Indirect: ${x.nodes.length} from ${x.nodes[0] ? x.nodes[0].via_label : 'a peer'}'s own records `, h('button', { class: 'lnk', onclick: () => { state.hops.splice(n, 1); d.summary.indirect_hosts = state.hops.reduce((m, y) => m + y.nodes.filter((z) => z.node.type === 'host').length, 0); drawAll(); } }, 'Remove')))); }
    function drawTable() {
      const rows = X.sortRows(X.rowsOf(d.items, c), c.sort, c.desc); const sort = { col: c.sort, dir: c.desc ? 'desc' : 'asc' };
      const pick = (label, key, options) => h('label', {}, label, h('select', { 'aria-label': label, onchange: (e) => ctx.setF({ [key]: e.target.value }) }, options.map(([v, l]) => h('option', { value: v, selected: c[{ xk: 'kind', xd: 'direction', xf: 'fresh' }[key]] === v ? 'selected' : null }, l))));
      const q = h('input', { type: 'search', 'aria-label': 'Search the table', placeholder: 'Search entity, port, process…', value: c.q, onchange: (e) => ctx.setF({ xq: e.target.value }) });
      tableBox.replaceChildren(h('h3', {}, `Everything the graph is built from (${d.total_items})`), muted('The same items as the graph, sortable, with the evidence for each. Click a row for its details.'),
        h('div', { class: 'toolbar', role: 'search' }, pick('Kind', 'xk', [['', 'Any kind'], ...X.KINDS]), pick('Direction', 'xd', [['', 'Any'], ['outbound', 'Outbound'], ['inbound', 'Inbound'], ['none', 'Not a connection']]), pick('Freshness', 'xf', [['', 'Any'], ['current', 'Current'], ['recent', 'Recent'], ['old', 'Old']]), h('label', {}, 'Search ', q)),
        rows.length ? table([{ label: 'Entity', sort: 'entity', cls: 'wide', render: (i) => h('div', {}, h('b', {}, i.entity.label), muted(X.KIND_SINGULAR[i.kind] + (i.entity.ip && i.entity.ip !== i.entity.label ? ' · ' + i.entity.ip : ''))) }, { label: 'Relationship', sort: 'relation', cls: 'wide', render: (i) => i.relation_text },
          { label: 'Basis', render: (i) => badge(i.basis === 'observed' ? 'b-ok' : 'b-medium', i.basis === 'observed' ? 'Observed' : 'Inferred', i.identity ? i.identity.text : '') }, { label: 'Direction', render: (i) => (i.direction === 'none' ? '—' : h('span', { title: i.direction_basis }, i.direction + (/derived/.test(i.direction_basis) ? ' (derived)' : ''))) },
          { label: 'Source', render: (i) => (i.sources || []).join(', ') }, { label: 'First', sort: 'first', render: (i) => (i.first ? ftime(i.first.replace('T', ' ').replace('Z', '')) : '—') }, { label: 'Last', sort: 'last', render: (i) => (i.last ? ftime(i.last.replace('T', ' ').replace('Z', '')) : '—') },
          { label: 'Freshness', sort: 'freshness', render: (i) => { const [tn, lb] = X.freshInfo(i.freshness.state); return badge(tn, lb, i.freshness.text); } }, { label: 'Seen', sort: 'count', render: (i) => (i.connections ? `${i.count} snap · ${i.connections} conn` : String(i.count)) }, { label: 'Confidence', render: (i) => h('span', { title: i.confidence.text }, i.confidence.level) },
          { label: 'Why it may matter', cls: 'wide', sort: 'priority', render: (i) => (i.why.length ? h('ul', { class: 'plain small' }, i.why.map((w) => h('li', {}, w.text))) : h('span', { class: 'muted' }, 'No reason recorded')) },
          { label: '', render: (i) => h('button', { class: 'lnk', onclick: (e) => { e.stopPropagation(); select(i.id, false); }, 'aria-label': 'Details of ' + i.entity.label }, 'Details') }], rows,
          { sort, onSort: (col) => ctx.setF(col === c.sort ? { xo: c.desc ? 'asc' : 'desc' } : { xs: col, xo: 'desc' }), onRow: (i) => select(i.id, false), rowClass: (i) => (state.sel === i.id ? 'sel' : '') }) : empty('No item matches these filters', 'This does not show there is no exposure: the filters narrow what is listed.'),
        h('div', { class: 'pager' }, `Showing ${d.items.length} of ${d.total_items} item(s)${d.hidden ? ` · ${d.hidden} more not loaded` : ''}`, d.hidden && limit < 500 ? h('button', { onclick: () => { limit = Math.min(500, limit + 200); load(); } }, `Load more (limit ${Math.min(500, limit + 200)})`) : null));
    }
    function drawAll() { drawChips(); drawGraph(); drawDetail(); drawHops(); drawTable(); }
    canvas.addEventListener('keydown', (ev) => { if (ev.target !== canvas) return; if (ev.key === '+' || ev.key === '=') zoomBy(1.25); else if (ev.key === '-') zoomBy(0.8); else if (ev.key === '0') fitView(); else if (ev.key === 'Escape') select('', false); });
    drawAll(); requestAnimationFrame(() => { if (root.isConnected) fitView(); });
  }
  load();
  return root;
}

function hostCard(d) {
  const x = d.host; return h('section', { class: 'panel' }, h('div', { class: 'row', style: { gap: '10px', flexWrap: 'wrap', alignItems: 'center' } }, h('h3', { style: { margin: 0 } }, x.hostname), badge('b-muted', x.os || 'OS not recorded'), x.criticality ? badge('b-' + (x.criticality === 'critical' ? 'high' : 'muted'), `criticality ${x.criticality}`, 'Set by an administrator') : badge('b-muted', 'criticality not set'), x.environment ? badge('b-muted', x.environment) : null,
    badge(X.freshInfo(x.freshness.state)[0], `host seen ${x.freshness.text}`)), muted(`${X.refreshedText(d)} Window: last ${d.window === '24h' ? '24 hours' : '7 days'}.`));
}
function compromiseCard(d) {
  const c = d.compromise; if (!c) return null; return h('section', { class: 'panel exp-compromise', 'aria-label': 'Evidence of compromise, separate from exposure' }, h('h3', {}, 'Evidence of compromise (separate from the exposure below)'), h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap', alignItems: 'center' } }, badge(COMPROMISE_TONE[c.state] || 'b-muted', COMPROMISE_LABEL[c.state] || c.state)), h('p', {}, c.text),
    muted('Exposure is what could be reached if the host were taken over. Compromise evidence is what says it may already have been. They are different questions.'));
}
function tiles(d, state) { return h('div', { class: 'exp-tiles', role: 'group', 'aria-label': 'Summary of observed exposure' }, X.summaryTiles(d.summary, d.sources).map((t) => h('div', { class: 'exp-tile', 'data-tile': t.key }, h('div', { class: 'exp-tile-v' }, String(t.value)), h('div', { class: 'exp-tile-l' }, t.label), h('div', { class: 'muted small' }, t.sub))), d.summary.broad_reach ? h('div', { class: 'exp-tile exp-wide' }, h('div', { class: 'muted small' }, d.summary.broad_reach)) : null); }
function sourcesCard(d) {
  return h('details', { class: 'panel exp-sources', open: d.sources.some((s) => ['failed', 'stale', 'partial'].includes(s.state)) ? 'open' : null }, h('summary', {}, `Data sources: ${d.sources.filter((s) => s.state === 'ok').length} read, ${d.sources.filter((s) => s.state === 'failed').length} failed, ${d.sources.filter((s) => s.state === 'not_collected').length} not collected`),
    table([{ label: 'Source', key: 'label' }, { label: 'State', render: (s) => badge(s.tone, s.state_label) }, { label: 'Records', render: (s) => String(s.count) }, { label: 'Newest record', render: (s) => (s.last ? when(s.last) : '—') }, { label: 'Note', cls: 'wide', render: (s) => s.error || s.note || '' }], X.sourceStrip(d.sources)));
}
function coverageCard(d) {
  return h('section', { class: 'panel blast-coverage' }, h('h3', {}, 'What this view cannot answer today'), muted('Not collected means the platform has no such data: nothing is drawn and nothing is guessed.'),
    table([{ label: 'Question', key: 'label' }, { label: 'Status', render: (c) => badge('b-muted', 'Not collected') }, { label: 'Why it matters here', cls: 'wide', key: 'note' }], d.coverage));
}

/** the incident context: a small, fast read of the affected hosts, then the exposure of the chosen one. Used by the Blast Radius page and the incident's "Blast radius" tab. */
export function incidentExposure(incident, ctx) {
  const root = h('div', {}); const c = ctx.c; const holder = h('div', {}); const head = h('div', {}); root.append(head, holder);
  const leave = navigationSignal(); const ctl = new AbortController(); leave.addEventListener('abort', () => ctl.abort(), { once: true });
  const draw = (inc) => {
    const hosts = inc.hosts || []; const chosen = c.host && hosts.some((x) => x.asset_id === c.host) ? c.host : c.host || (hosts[0] && hosts[0].asset_id) || '';
    const sel = h('select', { 'aria-label': 'Selected host', onchange: (e) => ctx.setF({ xh: e.target.value }) }, hosts.map((x) => h('option', { value: x.asset_id, selected: x.asset_id === chosen ? 'selected' : null }, `${x.hostname} (${x.alerts} alert${x.alerts === 1 ? '' : 's'})`)));
    const mode = (v, l) => h('button', { type: 'button', class: 'tab', role: 'tab', 'aria-selected': String(c.mode === v), onclick: () => ctx.setF({ xm: v === 'exposure' ? '' : v }) }, l);
    head.replaceChildren(...[h('div', { class: 'row', style: { gap: '10px', alignItems: 'center', flexWrap: 'wrap', margin: '8px 0' } }, ...[ctx.hideTitle ? null : h('b', {}, inc.incident.title), ctx.hideTitle ? null : badge('b-muted', inc.incident.severity || 'severity not set'), ctx.hideTitle ? null : badge('b-muted', inc.incident.status || ''), ctx.link ? ctx.link : null].filter(Boolean)),
      inc.hosts_state === 'failed' ? h('div', { class: 'notice rc-warn', role: 'status' }, `The affected hosts could not be read (${inc.hosts_error}). Enter a host below or retry.`) : null,
      h('div', { class: 'toolbar', role: 'search' }, h('label', {}, 'Selected host ', sel), h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'View' }, mode('exposure', 'Potential exposure if compromised'), mode('evidence', 'Incident evidence graph')))].filter(Boolean));
    holder.replaceChildren(); if (c.mode === 'evidence') holder.append(ctx.evidence()); else if (!chosen) holder.append(empty('No host is named by the alerts of this incident', 'Without an affected host there is no machine to analyse. This does not show that nothing was affected: the alerts name no host.')); else holder.append(exposureView(chosen, { ...ctx, incident: incident, c: { ...c, host: chosen } }));
  };
  const load = async () => {
    head.replaceChildren(h('div', { class: 'loading', role: 'status' }, 'Reading the incident and its affected hosts…'));
    try { draw(await apiBounded(`/exposure/incident?incident=${encodeURIComponent(incident)}`, { timeoutMs: 20000, signal: ctl.signal })); }
    catch (e) { if (e.kind === 'cancelled') return; const f = failureOf(e); head.replaceChildren(h('div', { class: 'panel exp-fail', role: 'alert' }, h('h3', {}, f.title), h('p', {}, f.text), f.retry ? h('p', {}, h('button', { class: 'primary', onclick: load }, 'Try again')) : null)); }
  };
  load(); return root;
}
