'use strict';
// POTENTIAL EXPOSURE IF A HOST WERE COMPROMISED (docs/exposure.md). Pure: no database, no network, no clock except `now`.
//
// What this answers: what the platform has OBSERVED around one machine, so an analyst can ask "if this were taken over, what is it already talking to, what does it offer to the network, and which accounts
// run on it?". It is an exposure analysis. It is NOT evidence that the host is compromised (that is shown separately, from alerts and analyst conclusions) and it does not say an attacker could reach anything:
//   * a recorded connection proves observed communication. It does not prove the remote host can be authenticated to, administered, is exploitable, or that anything would spread;
//   * "authenticate to", "administer", "depends on", "can access" are claimed ONLY where authorization, identity or dependency evidence exists. The platform collects none today (see `coverage`), so they never appear;
//   * a wildcard bind is shown as a bind. Whether it is reachable from the internet needs firewall and routing evidence, which is not collected;
//   * missing, stale, failed and not-collected data are different states and are never turned into a finding; the same connection is counted once however many snapshots recorded it.
const PI = require('../portinfo');
const O = require('../incident/outcome');

const FRESH_MIN = 6 * 60; const RECENT_MIN = 48 * 60;                  // evidence newer than 6 h is "current", up to 48 h "recent", older is "old"
const ADMIN = { 22: 'SSH', 23: 'Telnet', 3389: 'Remote Desktop', 5985: 'WinRM', 5986: 'WinRM (TLS)', 5900: 'VNC' };
const PRIVILEGED = /^(root|system|nt authority\\system|administrator|local ?system)$/i;
const MIN_FAMILY = (p) => String(p || '').toLowerCase().replace(/6$/, '');
const EMPTY = new Set(['', '0.0.0.0', '::', '-', '127.0.0.1', '::1']);
const isLoop = (ip) => /^127\./.test(ip) || ip === '::1';
const ms = (t) => { const v = Date.parse(String(t || '').replace(' ', 'T') + (/(Z|[+-]\d\d:?\d\d)$/i.test(String(t || '')) ? '' : 'Z')); return Number.isFinite(v) && v > 86400000 * 400 ? v : null; };
const iso = (t) => { const v = ms(t); return v === null ? '' : new Date(v).toISOString(); };
const SOURCE_STATES = ['ok', 'empty', 'stale', 'failed', 'not_collected', 'partial'];

/** how current a piece of evidence is, from its newest time */
function freshness(last, now) {
  const t = ms(last); if (t === null) return { state: 'unknown', age_min: null, text: 'No time recorded.' };
  const age = Math.max(0, Math.round((now - t) / 60000));
  const text = age < 90 ? `${age} min ago` : age < 2880 ? `${Math.round(age / 60)} h ago` : `${Math.round(age / 1440)} days ago`;
  return { state: age <= FRESH_MIN ? 'current' : age <= RECENT_MIN ? 'recent' : 'old', age_min: age, text };
}
/** how sure we are that the OBSERVATION happened (not how much it matters): one snapshot can be a transient socket */
const confidenceOf = (snapshots, stated) => (stated ? { level: 'high', text: 'Stated by an endpoint event record.' } : snapshots >= 3 ? { level: 'high', text: `Seen in ${snapshots} separate snapshots.` } : snapshots === 2 ? { level: 'medium', text: 'Seen in 2 snapshots.' }
  : { level: 'low', text: 'Seen in one snapshot only: it may have been a short-lived connection.' });
const scopeOf = (ip) => (isLoop(ip) ? 'loopback' : O.privateIp(ip) ? 'private' : O.isIp(ip) ? 'public' : 'unknown');
const portName = (port, proto, kb) => { const k = kb ? kb(port, proto) : null; return k ? k.service : ''; };
const clip = (s, n = 120) => { const t = String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').trim(); return t.length > n ? t.slice(0, n - 1) + '…' : t; };

const LIMITS_TEXT = {
  connection: 'A recorded connection proves observed communication. It does not show that the remote system can be authenticated to or administered from here, that it is exploitable, or that a compromise would spread to it.',
  inbound: 'A recorded inbound connection shows that this remote address connected to a service on this host. It does not show what the remote system could do with that access.',
  listener: 'A listener shows a service offered on a bind address. Reachability from other networks (including the internet) also depends on firewall and routing rules, which are not collected.',
  account: 'An account that runs processes on the host is observed from the process inventory. It does not show what that account can access elsewhere, and no credential is collected or shown.',
};
const COVERAGE = [
  { key: 'authz', label: 'Who can authenticate to or administer other systems', state: 'not_collected', note: 'No identity, authorization or access-control data is collected, so "can authenticate to", "can administer" and "can access" are never claimed. A connection on an administrative port is shown as an observation only.' },
  { key: 'deps', label: 'Service and asset dependencies', state: 'not_collected', note: 'There is no CMDB, service map or authoritative dependency inventory, so no "depends on" relationship is shown.' },
  { key: 'creds', label: 'Credentials, keys and secrets on the host', state: 'not_collected', note: 'Secrets are redacted on ingest and no credential inventory exists, so none is shown.' },
  { key: 'fw', label: 'Firewall and routing (what is reachable from where)', state: 'not_collected', note: 'No firewall, routing or NAT data is collected, so internet reachability is never inferred from a bind address.' },
  { key: 'flows', label: 'Network flow records', state: 'not_collected', note: 'Only socket snapshots from the host and, where enabled, endpoint connect/accept events are used. Traffic that never appears in one of them is not shown.' },
];

/** connection rows grouped by tuple (see the route's SQL) -> one flow per (direction, protocol, peer address, service port). Snapshots never multiply a flow. */
function flowsOf(conns, listenPorts, ownIps, now) {
  const by = new Map();
  for (const r of conns || []) {
    const proto = MIN_FAMILY(r.proto); const peer = String(r.remote_ip || ''); const lport = Number(r.local_port); const rport = Number(r.remote_port);
    if (EMPTY.has(peer) || isLoop(peer) || !rport || !O.isIp(peer) || ownIps.has(peer)) continue;
    const inbound = listenPorts.has(`${proto}/${lport}`);                   // the local port is a listener of THIS host: the peer connected to it
    const svc = inbound ? lport : rport; const key = `${inbound ? 'in' : 'out'}|${proto}|${peer}|${svc}`;
    const f = by.get(key) || { key, direction: inbound ? 'inbound' : 'outbound', direction_basis: inbound ? 'derived: the local port is a listener on this host' : 'derived: the local port is not a listener on this host (an ephemeral port)', stated: false, proto, peer, service_port: svc, processes: new Set(), tuples: new Set(), snapshots: 0, first: '', last: '', sources: new Set(['Connection snapshots']), samples: 0 };
    f.tuples.add(`${r.local_ip}:${lport}>${peer}:${rport}`); f.snapshots = Math.max(f.snapshots, Number(r.snapshots) || 1); f.samples += Number(r.rows) || 1; if (r.process) f.processes.add(String(r.process));
    const a = iso(r.first); const b = iso(r.last); if (a && (!f.first || a < f.first)) f.first = a; if (b && (!f.last || b > f.last)) f.last = b; by.set(key, f);
  }
  return by;
}
/** endpoint connect / accept events: the record states the direction. They join the same flow, so one flow is never listed twice. */
function addEvents(by, events, listenPorts, ownIps) {
  for (const e of events || []) {
    const proto = MIN_FAMILY(e.proto || 'tcp'); const inbound = e.direction === 'inbound' || e.action === 'accept'; const peer = String(inbound ? e.src_ip : e.dst_ip || ''); const svc = Number(inbound ? e.dst_port : e.dst_port);
    if (e.direction === 'unknown' || EMPTY.has(peer) || isLoop(peer) || !O.isIp(peer) || ownIps.has(peer) || !svc) continue;
    const key = `${inbound ? 'in' : 'out'}|${proto}|${peer}|${svc}`; const f = by.get(key) || { key, direction: inbound ? 'inbound' : 'outbound', direction_basis: '', stated: true, proto, peer, service_port: svc, processes: new Set(), tuples: new Set(), snapshots: 0, first: '', last: '', sources: new Set(), samples: 0 };
    f.stated = true; f.direction_basis = 'stated by the endpoint event record'; f.sources.add('Endpoint connection events'); f.samples += Number(e.n) || 1; if (e.name) f.processes.add(String(e.name));
    const a = iso(e.first); const b = iso(e.last); if (a && (!f.first || a < f.first)) f.first = a; if (b && (!f.last || b > f.last)) f.last = b; by.set(key, f);
  }
  return by;
}

/** the whole analysis. See the header for the rules. */
function build(inp) {
  const now = inp.now || Date.now(); const host = inp.host || null; const attrs = inp.attrs || new Map(); const kb = inp.portInfo || null; const owners = inp.owners || new Map(); const vulns = inp.peerVulns || new Map();
  const ownIps = new Set((host && host.ips) || []); const items = []; const notes = [];
  const at = (id) => attrs.get(id) || {};
  // ---- connections -> flows -> items (peers)
  const listenPorts = inp.listenPorts instanceof Set ? inp.listenPorts : new Set(inp.listenPorts || []);
  const flows = addEvents(flowsOf(inp.conns, listenPorts, ownIps, now), inp.netEvents, listenPorts, ownIps);
  const peerStats = new Map();
  for (const f of flows.values()) {
    const owner = owners.get(f.peer) || null; const a = owner ? at(owner.asset_id) : {}; const svcName = portName(f.service_port, f.proto, kb); const k = kb ? kb(f.service_port, f.proto) : null; const scope = scopeOf(f.peer); const why = [];
    if (ADMIN[f.service_port] && f.direction === 'outbound') why.push({ code: 'admin_protocol', text: `An administrative protocol (${ADMIN[f.service_port]}) was observed on this connection. Whether an account on this host could authenticate there is not known.` });
    if (ADMIN[f.service_port] && f.direction === 'inbound') why.push({ code: 'admin_protocol_in', text: `This remote address connected to this host's ${ADMIN[f.service_port]} service. Which accounts it used, and whether it succeeded, is not recorded here.` });
    if (k && ['avoid', 'sensitive'].includes(k.stance)) why.push({ code: 'sensitive_service', text: `The port policy rates ${k.service} "${k.stance}": ${k.why}` });
    if (owner && ['high', 'critical'].includes(a.criticality)) why.push({ code: 'critical_asset', text: `An administrator marked ${owner.hostname || owner.asset_id} as ${a.criticality} criticality.` });
    const v = owner ? vulns.get(owner.asset_id) : null; if (v && (Number(v.critical) > 0 || Number(v.exploited) > 0)) why.push({ code: 'peer_vulns', text: `That host has ${v.critical} critical finding(s)${Number(v.exploited) ? `, ${v.exploited} with a known exploit` : ''}. Open findings do not show it can be reached or exploited from this host.` });
    const conf = confidenceOf(f.snapshots, f.stated); const procs = [...f.processes].slice(0, 4);
    const id = `${f.direction === 'inbound' ? 'in' : 'out'}:${f.proto}:${f.peer}:${f.service_port}`;
    items.push({ id, kind: owner ? 'peer_host' : 'peer_address', hop: 1, indirect: false,
      entity: owner ? { type: 'host', id: 'h:' + owner.asset_id, label: owner.hostname || owner.asset_id, asset_id: owner.asset_id, ip: f.peer } : { type: 'address', id: 'a:' + f.peer, label: f.peer, ip: f.peer },
      identity: owner ? { basis: 'inferred', text: `The address is listed in the asset inventory for ${owner.hostname || owner.asset_id}. The record names the address, not the host.` } : { basis: 'none', text: scope === 'private' ? 'Private-network address that no managed host lists: an unmanaged system.' : scope === 'public' ? 'Public address (no managed host lists it).' : 'Address not in the inventory.' },
      relation: f.direction, relation_text: f.direction === 'outbound' ? `Observed connecting to ${f.peer}:${f.service_port}/${f.proto}${svcName ? ' (' + svcName + ')' : ''}` : `Observed connection from ${f.peer} to this host's ${f.service_port}/${f.proto}${svcName ? ' (' + svcName + ')' : ''}`,
      basis: 'observed', basis_text: 'A stored connection record states it.', direction: f.direction, direction_basis: f.direction_basis, proto: f.proto, port: f.service_port, service: svcName, processes: procs,
      sources: [...f.sources], first: f.first, last: f.last, freshness: freshness(f.last, now), count: f.snapshots || f.samples, connections: f.tuples.size || f.samples, confidence: conf, scope,
      why, limitations: [f.direction === 'inbound' ? LIMITS_TEXT.inbound : LIMITS_TEXT.connection, ...(f.stated ? [] : ['The direction is derived from this host\'s listener table, not stated by the record.']), ...(owner ? ['The peer host is identified by an inventory address match.'] : [])],
      criticality: owner ? a.criticality || '' : '', environment: owner ? a.environment || '' : '', peer_findings: v ? { critical: Number(v.critical) || 0, high: Number(v.high) || 0, exploited: Number(v.exploited) || 0 } : null,
      links: owner ? { host: `#/assets?asset=${encodeURIComponent(owner.asset_id)}` } : {} });
    const ps = peerStats.get(f.peer) || { out: 0, in: 0 }; ps[f.direction === 'inbound' ? 'in' : 'out']++; peerStats.set(f.peer, ps);
  }
  // ---- listeners
  const lAt = inp.listenersAt || '';
  for (const l of inp.listeners || []) {
    const bind = PI.bindOf((l.binds && l.binds[0]) || l.ip); const loop = bind.kind === 'loopback'; const wild = /^wildcard/.test(bind.kind); const kind = loop ? 'loopback' : wild ? 'wildcard' : 'interface';
    const proc = String((l.processes && l.processes[0]) || l.process || ''); const unknown = l.identity ? l.identity.state === 'unidentified' : !proc; const why = [];
    if (!loop && unknown) why.push({ code: 'unknown_listener', text: 'No process was mapped to this socket, so what is listening is not known.' });
    if (!loop && l.verdict === 'risky') why.push({ code: 'risky_listener', text: `The port policy rates ${l.service || 'this service'} risky when bound beyond loopback: ${l.why || ''}`.trim() });
    else if (!loop && l.verdict === 'review') why.push({ code: 'sensitive_service', text: `The port policy rates ${l.service || 'this service'} sensitive when bound beyond loopback: ${l.why || ''}`.trim() });
    if (wild) why.push({ code: 'wildcard_bind', text: 'Bound to all interfaces. Whether it is reachable from the internet is not known: firewall and routing evidence is needed.' });
    if (!loop && ADMIN[l.port]) why.push({ code: 'admin_service', text: `${ADMIN[l.port]} is an administrative service. Who can sign in to it is not recorded.` });
    items.push({ id: `ls:${MIN_FAMILY(l.proto)}:${(l.binds && l.binds.join(',')) || l.ip}:${l.port}`, kind: 'listener', hop: 1, indirect: false, entity: { type: 'service', id: `s:${l.port}/${MIN_FAMILY(l.proto)}`, label: `${l.port}/${MIN_FAMILY(l.proto)}${proc ? ' ' + proc : ''}`, port: l.port },
      identity: { basis: proc ? 'observed' : 'none', text: proc ? `Process ${proc}${l.pids && l.pids.length ? ' (pid ' + l.pids.slice(0, 3).join(', ') + ')' : ''} owns the socket, as mapped by the agent.` : 'The agent did not map this socket to a process.' },
      relation: 'listens_on', relation_text: `Listens on ${((l.binds || [l.ip]).filter(Boolean).join(', ')) || 'an address not recorded'}:${l.port}/${MIN_FAMILY(l.proto)}${l.service ? ' (' + l.service + ')' : ''}`, basis: 'observed', basis_text: 'The latest listener snapshot states it.', direction: 'none', direction_basis: '',
      proto: MIN_FAMILY(l.proto), port: Number(l.port), service: l.service || '', processes: proc ? [proc] : [], user: l.user || '', bind: { kind, address: (l.binds && l.binds[0]) || l.ip || '', text: bind.text }, sources: ['Listener snapshot'], first: iso(l.first || l.ts), last: iso(l.ts), freshness: freshness(l.ts, now), count: 1, connections: 0,
      confidence: { level: 'high', text: 'Read from the latest socket snapshot.' }, scope: kind, why, limitations: [LIMITS_TEXT.listener, ...(loop ? ['Loopback only: not reachable from the network.'] : [])], criticality: '', environment: '', peer_findings: null,
      links: { port: `#/ports?asset=${encodeURIComponent(host ? host.asset_id : '')}&port=${l.port}` } });
  }
  // ---- accounts that run processes on the host (process inventory)
  for (const a of inp.accounts || []) {
    const why = []; const listens = (a.listens || []).slice(0, 6);
    if (PRIVILEGED.test(String(a.user))) why.push({ code: 'privileged_account', text: `${a.user} is a privileged account. Processes that run as it act with its rights on this host.` });
    if (listens.length) why.push({ code: 'account_runs_listener', text: `Runs a service that listens on ${listens.join(', ')}.` });
    items.push({ id: `ac:${a.user}`, kind: 'account', hop: 1, indirect: false, entity: { type: 'account', id: 'u:' + a.user, label: clip(a.user, 60) }, identity: { basis: 'observed', text: 'The user name on a process of the latest process snapshot.' },
      relation: 'runs_processes', relation_text: `Runs ${a.procs} process${Number(a.procs) === 1 ? '' : 'es'} on this host`, basis: 'observed', basis_text: 'The latest process snapshot states it.', direction: 'none', direction_basis: '', sources: ['Process inventory'], first: iso(a.first), last: iso(a.last), freshness: freshness(a.last, now),
      count: Number(a.procs) || 0, connections: 0, confidence: { level: 'high', text: 'Read from the latest process snapshot.' }, why, limitations: [LIMITS_TEXT.account, 'A user name is not proof of one identity.'], scope: '', criticality: '', environment: '', peer_findings: null, links: {}, processes: [], proto: '', port: 0, service: '' });
  }
  // priority is only the ORDER things are listed in: more reasons it may matter first, then newer. It is not a risk score.
  const weight = (i) => i.why.reduce((s, w) => s + ({ critical_asset: 4, admin_protocol: 3, admin_protocol_in: 3, admin_service: 3, unknown_listener: 3, risky_listener: 3, sensitive_service: 2, peer_vulns: 2, privileged_account: 2, wildcard_bind: 1, account_runs_listener: 1 }[w.code] || 1), 0);
  for (const i of items) i.priority = weight(i);
  items.sort((a, b) => b.priority - a.priority || String(b.last).localeCompare(String(a.last)) || a.id.localeCompare(b.id));
  const hostsOut = new Set(items.filter((i) => i.kind === 'peer_host' && i.direction === 'outbound').map((i) => i.entity.asset_id)); const hostsIn = new Set(items.filter((i) => i.kind === 'peer_host' && i.direction === 'inbound').map((i) => i.entity.asset_id));
  const peers = items.filter((i) => i.kind === 'peer_host' || i.kind === 'peer_address'); const ls = items.filter((i) => i.kind === 'listener');
  const summary = {
    managed_hosts_outbound: hostsOut.size, managed_hosts_inbound: hostsIn.size, managed_hosts_total: new Set([...hostsOut, ...hostsIn]).size,
    services_observed: new Set(items.filter((i) => i.kind === 'peer_host' && i.direction === 'outbound').map((i) => `${i.entity.asset_id}|${i.proto}|${i.port}`)).size,
    unmanaged_peers: new Set(items.filter((i) => i.kind === 'peer_address').map((i) => i.entity.ip)).size, public_addresses: new Set(items.filter((i) => i.kind === 'peer_address' && i.scope === 'public').map((i) => i.entity.ip)).size,
    listeners: { total: ls.length, loopback: ls.filter((i) => i.bind.kind === 'loopback').length, interface: ls.filter((i) => i.bind.kind === 'interface').length, wildcard: ls.filter((i) => i.bind.kind === 'wildcard').length, unknown_owner: ls.filter((i) => i.why.some((w) => w.code === 'unknown_listener')).length },
    accounts: items.filter((i) => i.kind === 'account').length, indirect_hosts: 0, flows: peers.length,
    broad_reach: hostsOut.size >= 5 ? `This host was observed connecting to ${hostsOut.size} different managed hosts in the window.` : '',
  };
  const sources = (inp.sources || []).map((s) => ({ ...s, state: SOURCE_STATES.includes(s.state) ? s.state : 'failed' }));
  const lastTimes = sources.map((s) => ms(s.last)).filter((t) => t !== null); const refreshed = new Date(now).toISOString();
  return { scenario: 'Potential exposure if compromised', scenario_note: 'This is an exposure analysis from observed evidence. It does not show that this host is compromised, and an observed connection does not show that anything else could be reached or would be affected.',
    host: host ? { ...host, ...at(host.asset_id), freshness: freshness(host.last_seen, now), heartbeat: freshness(host.last_heartbeat, now) } : null, compromise: inp.compromise || { state: 'not_assessed', text: 'No incident was supplied, so no compromise evidence was read.', alerts: 0, conclusion: null },
    items, total_items: items.length, summary, sources, coverage: COVERAGE, notes, window: inp.window || '', refreshed_at: refreshed, newest_evidence: lastTimes.length ? new Date(Math.max(...lastTimes)).toISOString() : '', limits: inp.limits || {} };
}

/** the evidence-of-compromise block, kept apart from the exposure. state: confirmed (an analyst said so) | indicators (alerts name this host: detections, not proof) | none | not_assessed */
function compromiseOf({ alerts, conclusion, incident }) {
  const n = Number((alerts && alerts.n) || 0);
  if (conclusion && conclusion.value === 'attack_confirmed') return { state: 'confirmed', text: `An analyst concluded "${conclusion.label}"${conclusion.by ? ' (' + conclusion.by + ')' : ''}. That conclusion is about the incident; the exposure below is still only what was observed around this host.`, alerts: n, conclusion, incident: incident || '' };
  if (conclusion && ['benign', 'false_positive'].includes(conclusion.value)) return { state: 'ruled_out', text: `An analyst concluded "${conclusion.label}"${conclusion.by ? ' (' + conclusion.by + ')' : ''}.`, alerts: n, conclusion, incident: incident || '' };
  if (n > 0) return { state: 'indicators', text: `${n} alert${n === 1 ? '' : 's'} of this incident ${n === 1 ? 'was' : 'were'} raised on this host${alerts.last ? ' (latest ' + String(alerts.last).replace('T', ' ').slice(0, 16) + ' UTC)' : ''}. Alerts are detections, not proof of compromise, and no analyst has confirmed an attack.`, alerts: n, conclusion: null, incident: incident || '' };
  return { state: 'none', text: 'No alert of this incident names this host and no analyst conclusion confirms a compromise. That does not show the host is clean.', alerts: 0, conclusion: conclusion || null, incident: incident || '' };
}

module.exports = { build, compromiseOf, flowsOf, addEvents, freshness, confidenceOf, scopeOf, COVERAGE, ADMIN, FRESH_MIN, RECENT_MIN, LIMITS_TEXT, SOURCE_STATES };
