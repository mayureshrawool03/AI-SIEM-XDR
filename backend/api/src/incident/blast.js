'use strict';
// Blast radius of ONE incident: the entities the incident's own records name, and how those records link them. Pure (no database, no clock): the investigation route passes in what it already read.
//
// What is a node, and why it is there
//   * every node is named by a stored record of THIS incident (an alert of the incident, or an event those alerts cite). Hosts, accounts and addresses that merely exist in the inventory are not added.
//   * the inventory is used for one thing only: to say that an address a record names is listed for an inventoried host. That link is INFERRED (labelled so) and the host it reveals is a
//     "connected system", never an "affected host": nothing here says it was reached or impacted.
// Facts and inferences are kept apart on every node and edge:
//   observed  a stored record states the relationship itself (an alert on a host names an account; a process event names its parent; a connection record names the address and port).
//   inferred  derived from observed records plus something that is not itself a record of the incident (the inventory lists the address for that host). Never shown as confirmed.
// "Affected" means an alert of the incident was raised on the host. It does not mean the host was compromised: the page says what the evidence is, and never that an attack succeeded.
const O = require('./outcome');
const ATT = require('../attack/model');

const TYPES = ['alert', 'host', 'account', 'process', 'address', 'service', 'technique'];       // the types a view can contain (the incident of an incident view is its centre)
const ENTITY_TYPES = ['incident', ...TYPES];          // the types an entity-centred view can contain
const CENTER_TYPES = ['host', 'account', 'address'];
const TYPE_LABEL = { incident: 'Incident', alert: 'Alert', host: 'Host', account: 'Account', process: 'Process', address: 'Network address', service: 'Service / port', technique: 'ATT&CK technique' };
const REL = {
  alerted_on: ['Alert raised on', 'observed'], account: ['Account named in a record on', 'observed'], process: ['Process named in a record on', 'observed'], spawned: ['Started by (parent process)', 'observed'],
  run_by: ['Process run by account', 'observed'], connection: ['Connection recorded with', 'observed'], named_in_record: ['Address named in a record on', 'observed'], service: ['Port recorded on connection to', 'observed'],
  inventory_match: ['Address listed in the inventory for', 'inferred'], contains: ['Incident contains alert', 'observed'], names: ['Alert raised on', 'observed'],
  mitre: ['Detection rule maps the alert to technique', 'observed'],
};
// Which relationships have a direction the evidence supports. Structural ones always do (an alert is raised ON a host; a parent process STARTS its child). A connection has one only when it was
// stated by the record or worked out from the host\'s own inventory address (then `direction_inferred` says so). Associations (an account named on a host, an address named in a record) have none.
const DIRECTED = { alerted_on: true, contains: true, names: true, spawned: true, run_by: true, service: true, mitre: true, connection: true };
const HIDDEN_LIST_MAX = 1000; const DEFAULT_LIMIT = 40; const MAX_LIMIT = 300; const MAX_REFS = 6; const MAX_TECHNIQUES_PER_ALERT = 8;
const EMPTY_ADDR = new Set(['', '0.0.0.0', '::', '-', '127.0.0.1', '::1']);
const isoOf = (s) => { const t = String(s || '').replace(' ', 'T'); const ms = Date.parse(/(Z|[+-]\d\d:?\d\d)$/i.test(t) ? t : t + 'Z'); return Number.isFinite(ms) && ms > 86400000 * 400 ? new Date(ms).toISOString() : ''; };
const port = (v) => { const n = Number(v); return Number.isInteger(n) && n > 0 && n < 65536 ? String(n) : ''; };
const clip = (s, n = 120) => { const t = String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim(); return t.length > n ? t.slice(0, n - 1) + '…' : t; };
const PROTO = ['tcp', 'udp', 'icmp', 'icmpv6', 'sctp'];

function graph() {
  const nodes = new Map(); const edges = new Map();
  const touch = (o, ts, ref) => {
    if (ts) { if (!o.first || ts < o.first) o.first = ts; if (!o.last || ts > o.last) o.last = ts; }
    o.count++; if (ref && o.refs.length < MAX_REFS && !o.refs.some((r) => r.kind === ref.kind && r.id === ref.id)) o.refs.push({ ...ref, ts: ts || '' });
  };
  const node = (id, type, label, props, ts, ref) => {
    let n = nodes.get(id); if (!n) { n = { id, type, label: clip(label, 80), fact: 'observed', role: '', first: '', last: '', count: 0, refs: [], ...props }; nodes.set(id, n); } else Object.assign(n, props && { ...props, fact: n.fact === 'observed' ? 'observed' : props.fact || n.fact });
    touch(n, ts, ref); return n;
  };
  const edge = (from, to, kind, ts, ref, extra) => {
    const id = `${from}>${to}:${kind}`; let e = edges.get(id); if (!e) { e = { id, from, to, kind, label: REL[kind][0], fact: REL[kind][1], directed: !!DIRECTED[kind], first: '', last: '', count: 0, refs: [], ...extra }; edges.set(id, e); } touch(e, ts, ref); return e;
  };
  return { nodes, edges, node, edge };
}

/** the addresses, port and protocol a record states, from its own fields. direction only when the record says it. */
function netFacts(rec, kind) {
  const d = O.J(rec.data, {}); const c = O.J(rec.context, {}); const f = { ...(c.fields || {}), ...d, ...(d.fields || {}) };
  const pick = (...ks) => { for (const k of ks) { const v = f[k]; if (v !== undefined && v !== null && String(v).trim() !== '') return String(v).trim(); } return ''; };
  const dir = pick('direction', 'dir', 'traffic_direction').toLowerCase();
  const proto = pick('proto', 'protocol', 'ip_protocol').toLowerCase();
  return { src: rec.src_ip || pick('src_ip', 'srcip', 'source_ip'), dst: rec.dst_ip || pick('dst_ip', 'dstip', 'dest_ip', 'destination_ip'), dport: port(pick('dst_port', 'dstport', 'dest_port', 'destination_port')), proto: PROTO.includes(proto) ? proto : '',
    direction: /^(out|outbound|egress)/.test(dir) ? 'outbound' : /^(in|inbound|ingress)/.test(dir) ? 'inbound' : '', process: rec.process || pick('process', 'process_name', 'name'), pid: pick('pid'), parent: pick('parent_name'), ppid: pick('ppid'), family: rec.family || '' };
}

/** inp: { members, alerts, events, assets: [{asset_id, hostname, ips}], ipOwner: Map(ip -> {asset_id, hostname}), incident: {incident_id, first_ts, last_ts, alert_count}, eventsWanted: n } */
/** the graph of ONE incident */
function build(inp) { return assemble(inp, 'incident'); }

/** the graph around ONE host, account or network address: the incidents whose alerts name it, those alerts, and what the same records name next to it. inp.center = {type, id}; inp.members are the alerts that name it. */
function entityGraph(inp) { return assemble(inp, 'entity'); }

function assemble(inp, mode) {
  const g = graph(); const members = inp.members || []; const alerts = inp.alerts || []; const events = inp.events || []; const assetById = new Map((inp.assets || []).map((a) => [a.asset_id, a]));
  const inc = inp.incident || {}; const incId = 'inc'; const titles = new Map((inp.incidents || []).map((x) => [x.incident_id, x]));
  if (mode === 'incident') g.node(incId, 'incident', inc.incident_id || 'incident', { fact: 'observed', center: true }, '', null);
  const incNodeOf = (rec) => { if (mode === 'incident') return incId; const id = String(rec.incident_id || ''); if (!id) return ''; const t = titles.get(id) || {}; g.node('inc:' + id, 'incident', clip(t.title || id, 60), { fact: 'observed', incident_id: id, severity: t.severity || '' }, '', null); return 'inc:' + id; };
  const hostKey = (assetId, hostname) => (assetId ? 'h:' + assetId : hostname ? 'hn:' + String(hostname).toLowerCase() : '');
  const ownIps = (assetId) => new Set(((assetById.get(assetId) || {}).ips || []).filter(Boolean));
  const alertById = new Map(alerts.map((a) => [a.alert_id, a]));

  const hostOf = (rec, ts, ref, incNode) => {
    const key = hostKey(rec.asset_id, rec.hostname); if (!key) return '';
    const inv = assetById.get(rec.asset_id) || {}; g.node(key, 'host', rec.hostname || inv.hostname || rec.asset_id, { role: 'affected', fact: 'observed', asset_id: rec.asset_id || '', ips: (inv.ips || []).slice(0, 6), os: inv.os || '' }, ts, ref);
    if (incNode) g.edge(incNode, key, 'alerted_on', ts, ref); return key;
  };
  const addRecord = (rec, kind, id, ts, incNode) => {
    const ref = { kind, id }; const host = hostOf(rec, ts, ref, incNode); const nf = netFacts(rec, kind);
    if (!host) return '';
    const user = clip(rec.user || '', 60);
    if (user) { g.node('u:' + user.toLowerCase(), 'account', user, {}, ts, ref); g.edge(host, 'u:' + user.toLowerCase(), 'account', ts, ref); }
    let proc = '';
    if (nf.process) {
      proc = `p:${host}:${nf.process.toLowerCase()}`; g.node(proc, 'process', nf.process, { host, pids: nf.pid ? [nf.pid] : [] }, ts, ref); const n = g.nodes.get(proc); if (nf.pid && !n.pids.includes(nf.pid)) n.pids.push(nf.pid);
      g.edge(host, proc, 'process', ts, ref);
      if (nf.family === 'process' && user) g.edge(proc, 'u:' + user.toLowerCase(), 'run_by', ts, ref);
      if (nf.parent) { const pp = `p:${host}:${nf.parent.toLowerCase()}`; g.node(pp, 'process', nf.parent, { host, pids: nf.ppid ? [nf.ppid] : [] }, ts, ref); g.edge(pp, proc, 'spawned', ts, ref); g.edge(host, pp, 'process', ts, ref); }
    }
    // addresses: the end that is this host's own inventory address is the host itself; the other end is a network address named by the record
    const own = ownIps(rec.asset_id); const ends = [['src', nf.src], ['dst', nf.dst]].filter(([, ip]) => ip && !EMPTY_ADDR.has(ip) && O.isIp(ip));
    for (const [role, ip] of ends) {
      if (own.has(ip)) continue;
      const aid = 'a:' + ip; g.node(aid, 'address', ip, { role }, ts, ref); const n = g.nodes.get(aid); n.roles = n.roles || []; if (!n.roles.includes(role)) n.roles.push(role);
      const from = proc || host;
      const basis = nf.direction ? 'stated by the record' : "worked out from the host's own inventory address; the record does not state a direction";
      if (nf.direction === 'inbound' || (!nf.direction && role === 'src' && own.has(nf.dst))) g.edge(aid, host, 'connection', ts, ref, { direction: 'inbound', direction_basis: basis, direction_inferred: !nf.direction });
      else if (nf.direction === 'outbound' || (!nf.direction && role === 'dst' && own.has(nf.src))) g.edge(from, aid, 'connection', ts, ref, { direction: 'outbound', direction_basis: basis, direction_inferred: !nf.direction });
      else g.edge(host, aid, 'named_in_record', ts, ref, { role });
      const owner = (inp.ipOwner && inp.ipOwner.get(ip)) || null;
      if (owner && owner.asset_id && owner.asset_id !== rec.asset_id) {
        const ok = 'h:' + owner.asset_id; const exists = g.nodes.get(ok);
        g.node(ok, 'host', owner.hostname || owner.asset_id, { role: exists && exists.role === 'affected' ? 'affected' : 'connected', asset_id: owner.asset_id, fact: exists ? exists.fact : 'inferred' }, ts, null);
        g.edge(aid, ok, 'inventory_match', ts, { kind: 'inventory', id: owner.asset_id });
      }
      if (nf.dport && role === 'dst') { const sid = `s:${ip}:${nf.dport}/${nf.proto || '?'}`; g.node(sid, 'service', `${nf.dport}/${nf.proto || 'protocol not recorded'}`, { address: ip }, ts, ref); g.edge(aid, sid, 'service', ts, ref); }
    }
    return host;
  };
  for (const m of members) {
    const incNode = incNodeOf(m); const ts = isoOf(m.at || m.ts); const host = addRecord(m, 'alert', m.alert_id, ts, incNode);
    if (!host) continue;
    // the alert itself is a node (a "detection"): it names the host it was raised on, and the incident contains it. Bounded by the view limit like every other entity.
    const aid = 'al:' + m.alert_id; const aref = { kind: 'alert', id: m.alert_id };
    g.node(aid, 'alert', clip(m.rule_id || m.alert_id, 40), { fact: 'observed', alert_id: m.alert_id, level: m.level, rule_id: clip(m.rule_id, 80), description: clip(m.description, 160) }, ts, aref);
    if (incNode) g.edge(incNode, aid, 'contains', ts, aref); g.edge(aid, host, 'names', ts, aref);
    // ATT&CK techniques: only those the alert record itself carries (the detection rule's own metadata). The mapping is how the rule is labelled; it is not evidence that the technique was used.
    const map = ATT.mappingOf('alerts', String(m.rule_id || ''));
    for (const tid of [...new Set((Array.isArray(m.mitre_ids) ? m.mitre_ids : []).map(String))].filter((x) => ATT.ID.test(x)).slice(0, MAX_TECHNIQUES_PER_ALERT)) {
      const d = ATT.describe(tid); const fact = map.relation === 'direct' ? 'observed' : 'inferred';
      g.node('t:' + tid, 'technique', d.name ? `${tid} ${d.name}` : tid, { fact, technique_id: tid, technique_name: d.name, tactics: d.tactics.length ? d.tactics : [].concat(m.mitre_tactics || []).map((x) => clip(x, 40)).slice(0, 4), url: d.url, mapping_confidence: map.confidence, mapping_why: map.why,
        note: 'How the detection rule is labelled. A rule match is not proof that this technique was used, and no attack success is shown.' }, ts, aref);
      g.edge(aid, 't:' + tid, 'mitre', ts, aref, { fact, basis: map.why, mapping_confidence: map.confidence });
    }
  }
  for (const e of events) addRecord(e, 'event', e.event_id, isoOf(e.at || e.ts), '');
  // linked alerts that are not incident members still carry the same facts (the investigation reads them separately); an alert already counted as a member is skipped
  const memberIds = new Set(members.map((m) => m.alert_id));
  for (const a of alerts) if (!memberIds.has(a.alert_id)) addRecord(a, 'alert', a.alert_id, isoOf(a.at || a.ts), mode === 'incident' ? incId : '');

  // a host inferred as "connected" that later turned out to be affected keeps role affected (handled in node merge). Shared account names are listed, not joined.
  const hostsOfAccount = new Map();
  for (const e of g.edges.values()) if (e.kind === 'account') (hostsOfAccount.get(e.to) || hostsOfAccount.set(e.to, new Set()).get(e.to)).add(e.from);
  for (const [uid, hs] of hostsOfAccount) { const n = g.nodes.get(uid); n.on_hosts = [...hs].map((h) => (g.nodes.get(h) || {}).label).filter(Boolean); n.note = hs.size > 1 ? `The same account name appears on ${hs.size} hosts of this incident. A name match does not prove it is one identity or that the account was used to move between them.` : ''; }

  // the centre of an entity view is the entity the analyst chose, found among the nodes the records created; if no record names it there is no centre (and nothing is invented)
  let center = null;
  if (mode === 'incident') center = { id: incId, type: 'incident', label: inc.incident_id || 'incident' };
  else if (inp.center) {
    const want = String((inp.center || {}).id || '').toLowerCase(); const type = (inp.center || {}).type;
    const hit = [...g.nodes.values()].find((n) => n.type === type && (type === 'host' ? (String(n.asset_id || '').toLowerCase() === want || n.label.toLowerCase() === want) : n.label.toLowerCase() === want));
    if (hit) { hit.center = true; center = { id: hit.id, type, label: hit.label }; }
  }
  for (const n of g.nodes.values()) if (['host', 'account', 'address'].includes(n.type)) n.entity = { type: n.type, id: n.type === 'host' ? (n.asset_id || n.label) : n.label };
  // bounded: most-evidenced nodes first; the centre, the incidents of an entity view and every affected host (incident view) always stay
  const everyNode = [...g.nodes.values()]; const everyEdge = [...g.edges.values()];       // the summary counts EVERYTHING the records name, drawn or not
  const limit = Math.min(Math.max(Number(inp.limit) || DEFAULT_LIMIT, 10), MAX_LIMIT); let list = [...g.nodes.values()]; let hidden = 0; let hiddenList = [];
  if (list.length > limit) {
    const keep = new Set(list.filter((n) => n.center || (mode === 'incident' ? n.role === 'affected' : n.type === 'incident')).map((n) => n.id)); for (const n of list.sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))) { if (keep.size >= limit) break; keep.add(n.id); }
    // nothing is dropped silently: every entity that is not drawn is listed (type, name, how many records name it, when), and "show more" raises the limit
    hiddenList = list.filter((n) => !keep.has(n.id)).map((n) => ({ id: n.id, type: n.type, type_label: TYPE_LABEL[n.type], label: n.label, fact: n.fact, role: n.role, count: n.count, first: n.first, last: n.last })); hidden = hiddenList.length; list = list.filter((n) => keep.has(n.id));
  }
  const ids = new Set(list.map((n) => n.id)); const eds = [...g.edges.values()].filter((e) => ids.has(e.from) && ids.has(e.to));
  const viewTypes = mode === 'entity' ? ENTITY_TYPES : TYPES;
  const byType = (fact) => Object.fromEntries(viewTypes.map((t) => [t, everyNode.filter((n) => n.type === t && (t !== 'host' || (fact === 'confirmed' ? n.role === 'affected' : n.role === 'connected')) && (t === 'host' || (fact === 'confirmed' ? n.fact === 'observed' : n.fact === 'inferred'))).length]));
  const times = [...everyNode, ...everyEdge].flatMap((x) => [x.first, x.last]).filter(Boolean).sort();
  const famCount = (f) => events.filter((e) => e.family === f).length;
  const sources = [
    { key: 'members', label: mode === 'incident' ? 'Alerts of this incident' : 'Alerts of incidents that name this entity', state: members.length ? 'used' : 'empty', count: members.length, note: Number(inc.alert_count) > members.length ? `${members.length} of ${inc.alert_count} alert records are stored with the incident (a sample), so entities named only by the others are not shown.` : '' },
    { key: 'alerts', label: 'Linked alert records (addresses, ports)', state: alerts.length ? 'used' : 'empty', count: alerts.length, note: '' },
    { key: 'events', label: 'Linked events (processes, accounts, connections)', state: events.length ? 'used' : (inp.eventsWanted ? 'unavailable' : 'empty'), count: events.length, note: inp.eventsWanted && events.length < inp.eventsWanted ? `${inp.eventsWanted - events.length} of ${inp.eventsWanted} linked events could not be found (outside retention or not stored).` : '' },
    { key: 'process', label: 'Process telemetry among the events', state: famCount('process') ? 'used' : 'empty', count: famCount('process'), note: '' },
    { key: 'network', label: 'Endpoint connection telemetry among the events', state: famCount('network') ? 'used' : 'empty', count: famCount('network'), note: '' },
    { key: 'inventory', label: 'Asset inventory (only to match an address a record names)', state: (inp.ipOwner && inp.ipOwner.size) ? 'used' : 'empty', count: inp.ipOwner ? inp.ipOwner.size : 0, note: '' },
  ];
  const confirmed = byType('confirmed'); const inferred = byType('inferred');
  const entities = everyNode.filter((n) => !n.center).length;
  return {
    nodes: list.map((n) => ({ ...n, type_label: TYPE_LABEL[n.type] })), edges: eds.map((e) => ({ ...e })), type_totals: Object.fromEntries(viewTypes.map((t) => [t, everyNode.filter((n) => n.type === t).length])), hidden_nodes: hidden, hidden: hiddenList.slice(0, HIDDEN_LIST_MAX), limit, limit_max: MAX_LIMIT, total_entities: Math.max(0, g.nodes.size - (center ? 1 : 0)), center, mode,
    summary: { confirmed, inferred, entities, time_range: times.length ? { first: times[0], last: times[times.length - 1] } : null, observed_edges: everyEdge.filter((e) => e.fact === 'observed').length, inferred_edges: everyEdge.filter((e) => e.fact === 'inferred').length, drawn_entities: list.filter((n) => !n.center).length },
    sources, gaps: gapsOf({ members, events, list, sources, entities, inp, mode, center }), coverage: coverageOf({ events, members, mode }), legend: LEGEND, types: viewTypes.map((t) => [t, TYPE_LABEL[t]]), relations: Object.entries(REL).map(([k, [label, fact]]) => ({ key: k, label, fact })),
    note: mode === 'incident' ? 'Every entity here is named by a stored record of this incident. "Affected" means an alert of the incident was raised on that host; it does not mean the host was compromised. Inferred links are hypotheses from the inventory and are never confirmed impact.'
      : 'Every entity here is named by a stored alert or event that also names the chosen entity. Sharing a record is a fact about the records; it does not show that the entity was compromised, that the incidents are related, or that anything spread. Inferred links are hypotheses from the inventory.',
  };
}

const LEGEND = [
  { fact: 'observed', label: 'Observed', text: 'A stored alert or event states the relationship. Solid line.' },
  { fact: 'inferred', label: 'Inferred', text: 'Derived by matching an address a record names to the asset inventory. Dashed line. A hypothesis, not confirmed impact.' },
];

/** what is missing and what could reveal more: concrete, tied to the telemetry that is absent */
function gapsOf({ members, events, list, sources, entities, inp, mode, center }) {
  const gaps = []; const types = new Set(list.map((n) => n.type));
  if (mode === 'entity' && !center) { gaps.push({ field: 'This entity', text: 'No stored alert of an incident in this time range names it.', needs: 'Widen the time range, or check the spelling: a host is matched by its asset id or exact host name, an account by its exact name, an address by its exact IP. An entity that no record names has no graph; it is not shown as safe.' }); return gaps; }
  if (!members.length) gaps.push({ field: 'Alerts of this incident', text: 'No alert records are stored with this incident, so no entity can be linked to it.', needs: 'Open the Related alerts section; the incident may be older than the alert retention.' });
  else if (!entities) gaps.push({ field: 'Linked entities', text: 'The alerts of this incident name no host, account, process or address.', needs: 'Rules that record the host, user and addresses (for example authentication, firewall or web-server decoders) would link entities to it.' });
  if (!types.has('process')) gaps.push({ field: 'Processes', text: 'No record of this incident names a process.', needs: 'Endpoint process telemetry (the agent\'s auditd/Sysmon process collector, docs/process-telemetry.md) would show what ran on the affected hosts.' });
  if (!types.has('address')) gaps.push({ field: 'Network addresses and services', text: 'No record of this incident names a source or destination address.', needs: 'A log source that records client or peer addresses (for example sshd, firewall, IDS or web-server logs), or endpoint connection telemetry.' });
  if (!types.has('technique')) gaps.push({ field: 'ATT&CK techniques', text: 'No alert of this view carries an ATT&CK mapping, so no technique is drawn.', needs: 'Detection rules that carry MITRE metadata (the Wazuh ruleset and the platform\'s own rules do). A technique is drawn only because an alert record carries it; "no technique" never means none occurred.' });
  if (!types.has('account')) gaps.push({ field: 'Accounts', text: 'No record of this incident names an account.', needs: 'Authentication or process telemetry that records the user.' });
  const evSrc = sources.find((s) => s.key === 'events'); if (evSrc && evSrc.state === 'unavailable') gaps.push({ field: 'Linked events', text: 'The events the alerts cite could not be read.', needs: 'They may be outside retention. Processes and connections come from those events.' });
  if (types.has('address') && !(inp.ipOwner && inp.ipOwner.size)) gaps.push({ field: 'Connected systems', text: 'None of the addresses is listed in the asset inventory, so no connected system can be named.', needs: 'Agents on those systems (so the inventory knows their addresses). An unlisted address stays an address; it is not assumed to be an unmonitored host.' });
  gaps.push({ field: 'Reach and movement', text: 'This view shows what the incident\'s records name. It does not show whether an attacker moved between systems or what else could be reached.', needs: 'Sign-in records with source addresses on the destination hosts, and network flow or firewall logs, would show recorded movement.' });
  return gaps;
}

/** which kinds of entity KAVACH can show, and which it has no telemetry for: a gap is stated, never filled with a made-up node */
function coverageOf({ events, members, mode }) {
  const fam = (f) => events.some((e) => e.family === f);
  return [
    { type: 'Alerts (detections)', state: members.length ? 'collected' : 'partial', note: 'The alert records stored with the incident. Alert text is shown as recorded; a detection is a lead, not proof of compromise.' },
    { type: 'ATT&CK techniques', state: members.some((m) => Array.isArray(m.mitre_ids) && m.mitre_ids.length) ? 'collected' : 'partial', note: 'Only techniques an alert record itself carries (the rule\'s own metadata). It labels the detection; it does not show the technique was used, and no technique is guessed from behaviour.' },
    { type: 'Hosts', state: 'collected', note: 'Hosts with an agent that an alert was raised on, matched to the inventory.' },
    { type: 'Accounts', state: members.some((m) => m.user) || events.some((e) => e.user) ? 'collected' : 'partial', note: 'User names as written on alerts and events. Not identity-provider accounts: a name is not proof of one identity.' },
    { type: 'Processes', state: fam('process') ? 'collected' : 'partial', note: fam('process') ? 'From endpoint process events cited by the alerts.' : 'Only when an alert names a process or endpoint process telemetry (auditd/Sysmon, migration 032) is collected and cited.' },
    { type: 'Network peers and services', state: fam('network') || members.some((m) => m.src_ip || m.dst_ip) ? 'collected' : 'partial', note: 'Addresses and ports on alerts and events (not network flow records).' },
    { type: 'Machine identities and service accounts', state: 'not collected', note: 'No record links one to an incident. Kubernetes RBAC subjects exist on the Kubernetes page only; to map them, cloud or identity audit logs (for example Kubernetes audit, cloud IAM) would have to be ingested.' },
    { type: 'Cloud and SaaS applications', state: 'not collected', note: 'KAVACH has no cloud-provider or SaaS integration, so none can be shown. Their audit logs (for example Microsoft 365, Google Workspace, AWS CloudTrail) would be needed.' },
    { type: 'Other devices (laptops, phones, IoT)', state: 'not collected', note: 'Only machines running a KAVACH agent are hosts. A device management (MDM) or network-access (NAC) feed would be needed for the rest.' },
    { type: 'Secrets, keys and credentials', state: 'not collected', note: 'Secret values are redacted on ingest and there is no inventory of secrets or keys, so none is shown. Secret-scanner or vault audit-log integration would be needed for access evidence.' },
  ];
}

module.exports = { build, entityGraph, coverageOf, ENTITY_TYPES, CENTER_TYPES, TYPES, TYPE_LABEL, REL, DIRECTED, LEGEND, DEFAULT_LIMIT, MAX_LIMIT, isoOf };
