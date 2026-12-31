'use strict';
// Recommendations: blast radius. Pure.
// KNOWN entities are the ones the evidence names (rules.js put them there). POTENTIAL entities are added here, and only when a stored record connects them to a known one:
//   the same personal account was active there; the same source address was seen there; a network connection in the latest snapshot links the two hosts; and, for services,
//   something else is listening on a known host. Each carries the reason. A connection or a shared account shows a PATH, not that anything travelled along it.
// Everything that could not be checked is listed as unknown. An empty list is never presented as "nothing else is affected".
const M = require('./model');
const { isGenericUser, plural, bag } = M;

const MAX_POTENTIAL = 40;

/** links: { userHosts: Map(user -> [{asset_id, n}]), srcHosts: Map(ip -> [{asset_id, n}]), connections: [{asset_id, remote_ip, remote_port, process}], ipOwner: Map(ip -> asset_id),
 *           listeners: Map(asset_id -> [{port, proto, service, exposed}]), snapshots: Set(asset_id with a connection snapshot), failed: { users, sources, connections, services } (reason strings) } */
function blastRadius(rec, ctx, links) {
  const known = rec.known; const hosts = bag(); const users = bag(); const services = bag(); const relationships = []; const unknown = [...rec.unknown];
  const nameOf = (id) => (ctx.assets.get(id) || {}).hostname || id;
  const relate = (from, to, type, detail) => { if (relationships.length < 60 && !relationships.some((r) => r.from === from && r.to === to && r.type === type)) relationships.push({ from, to, type, detail }); };
  const knownHosts = known.hosts.list();

  // observed relationships among the known entities themselves
  for (const u of known.users.list()) for (const at of links.userHosts.get(u.id) || []) if (known.hosts.has(at.asset_id)) relate('User ' + u.name, nameOf(at.asset_id), 'account active on host', `${plural(at.n, 'record')} in the time range`);
  for (const s of known.sources.list()) for (const at of links.srcHosts.get(s.id) || []) if (known.hosts.has(at.asset_id)) relate('Address ' + s.name, nameOf(at.asset_id), 'seen as a source on host', `${plural(at.n, 'record')} in the time range`);

  // 1. the same personal account was active on another host
  let genericSkipped = [];
  for (const u of known.users.list()) {
    if (isGenericUser(u.id)) { genericSkipped.push(u.name); continue; }
    for (const at of links.userHosts.get(u.id) || []) {
      if (known.hosts.has(at.asset_id)) continue;
      hosts.add(at.asset_id, nameOf(at.asset_id), `The account ${u.name} was also active here (${plural(at.n, 'record')})`, at.n);
      relate('User ' + u.name, nameOf(at.asset_id), 'account also active on host', `${plural(at.n, 'record')} in the time range`);
    }
  }
  // 2. the same source address was seen on another host
  for (const s of known.sources.list()) {
    for (const at of links.srcHosts.get(s.id) || []) {
      if (known.hosts.has(at.asset_id)) continue;
      hosts.add(at.asset_id, nameOf(at.asset_id), `The source address ${s.name} also appears here (${plural(at.n, 'record')})`, at.n);
      relate('Address ' + s.name, nameOf(at.asset_id), 'also seen as a source on host', `${plural(at.n, 'record')} in the time range`);
    }
  }
  // 3. network connections in the latest snapshot, in either direction
  for (const c of links.connections) {
    const peer = links.ipOwner.get(c.remote_ip); if (!peer || peer === c.asset_id) continue;
    const from = known.hosts.has(c.asset_id), to = known.hosts.has(peer);
    if (!from && !to) continue;
    const detail = `${nameOf(c.asset_id)} had a connection to ${c.remote_ip}:${c.remote_port}${c.process ? ' (process ' + M.clip(c.process, 40) + ')' : ''} in its latest snapshot`;
    relate(nameOf(c.asset_id), nameOf(peer), 'network connection', detail);
    const other = from && !to ? peer : !from && to ? c.asset_id : '';
    if (other) hosts.add(other, nameOf(other), detail);
  }
  // accounts seen on known hosts in the same evidence are already known; services: what else listens on a known host
  for (const h of knownHosts) {
    for (const l of links.listeners.get(h.id) || []) {
      const id = `port:${l.proto}/${l.port}`;
      if (known.services.has(id) || !l.exposed) continue;
      services.add(id + '@' + h.id, `${l.service} (${l.port}/${l.proto}) on ${h.name}`, 'Listening beyond localhost on a known host; it would be affected if that host were compromised or taken offline');
    }
  }

  // ---------------------------------------------------------------- what is not known
  if (!knownHosts.length) unknown.unshift('No host could be identified from the evidence, so the number of affected hosts is unknown.');
  if (genericSkipped.length) unknown.push(`Shared or system accounts (${[...new Set(genericSkipped)].slice(0, 5).join(', ')}) were not used to link hosts: the same name elsewhere does not mean the same credential.`);
  for (const [k, label] of [['users', 'other hosts used by the same accounts'], ['sources', 'other hosts that saw the same source addresses'], ['connections', 'network connections between hosts'], ['services', 'services listening on the affected hosts']])
    if (links.failed[k]) unknown.push(`Could not check ${label}: ${links.failed[k]}.`);
  for (const [kind, ids, label] of [['users', known.users.list(), 'accounts'], ['sources', known.sources.list(), 'source addresses']]) {
    const n = links.skipped && links.skipped[kind] ? ids.filter((x) => links.skipped[kind].has(x.id)).length : 0;
    if (n) unknown.push(`${n} of these ${label} were not looked up on other hosts (too many in this reading), so more hosts may be connected.`);
  }
  const noSnapshot = knownHosts.filter((h) => !links.snapshots.has(h.id));
  if (!links.failed.connections && noSnapshot.length) unknown.push(`No recent network connection snapshot for ${noSnapshot.slice(0, 4).map((h) => h.name).join(', ')}${noSnapshot.length > 4 ? ` and ${noSnapshot.length - 4} more` : ''}, so their connections to other hosts are unknown.`);
  const noCrit = knownHosts.filter((h) => !(ctx.attributes.get(h.id) || {}).criticality);
  if (noCrit.length) unknown.push(`Business criticality is not set for ${noCrit.length === knownHosts.length ? 'the affected hosts' : plural(noCrit.length, 'affected host')}.`);
  unknown.push('The platform does not collect a map of which applications or business services depend on each other, so effects on dependent services are unknown.');

  const potentialHosts = hosts.list().sort((a, b) => b.why.length - a.why.length || b.count - a.count || a.name.localeCompare(b.name));
  if (potentialHosts.length > MAX_POTENTIAL) unknown.push(`${potentialHosts.length} potentially connected hosts were found; ${MAX_POTENTIAL} are listed.`);
  const detail = (list) => list.map((h) => { const a = ctx.attributes.get(h.id) || {}; return { ...h, criticality: a.criticality || '', environment: a.environment || '' }; });
  const knownOut = { hosts: detail(knownHosts), users: known.users.list(), sources: known.sources.list(), services: known.services.list(), assets: known.assets.list() };
  return {
    known: knownOut,
    potential: { hosts: detail(potentialHosts.slice(0, MAX_POTENTIAL)), users: users.list(), services: services.list().slice(0, 40) },
    counts: { known_hosts: knownHosts.length, potential_hosts: potentialHosts.length, known_users: knownOut.users.length, known_services: knownOut.services.length, known_assets: knownOut.assets.length, potential_services: services.size },
    scope: !knownHosts.length ? 'unknown' : 'partial',        // never "complete": dependencies and reachability are not collected
    relationships, unknown: [...new Set(unknown)],
  };
}

module.exports = { blastRadius, MAX_POTENTIAL };
