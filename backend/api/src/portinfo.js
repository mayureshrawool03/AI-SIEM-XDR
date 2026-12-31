'use strict';
// Open-port identity and exposure (pure functions, no I/O). Three questions are answered SEPARATELY, because mixing them is what made unfamiliar ports read as "unknown":
//   1. IDENTITY  what is this listener?    process the agent mapped to the socket (evidence) > service-registry hint (a guess from the port number) > "Unidentified service".
//   2. EXPOSURE  where is it bound?        loopback / one interface / wildcard IPv4 / wildcard IPv6. A wildcard bind is not "reachable from the internet": firewalls and NAT are not visible.
//   3. POLICY    does the estate expect it? approved / reference stance / no stance. Decided in routes/ports.js, never from identity alone.
// A registry entry is a HINT about what usually uses a port. It is never shown as the process, never as the business purpose, and never as proof the port is benign or malicious.
const net = require('net');

// port/proto -> what it is usually used for. basis: 'iana' (registered by IANA) | 'common' (a widely used default of a product, not a registration).
const REGISTRY = [
  [53, 'both', 'DNS', 'iana'], [67, 'udp', 'DHCP server', 'iana'], [68, 'udp', 'DHCP client', 'iana'], [111, 'both', 'rpcbind (ONC RPC portmapper)', 'iana'], [123, 'udp', 'NTP', 'iana'], [137, 'udp', 'NetBIOS name service', 'iana'],
  [138, 'udp', 'NetBIOS datagram', 'iana'], [161, 'udp', 'SNMP', 'iana'], [323, 'udp', 'chrony (NTP control)', 'common'], [514, 'udp', 'syslog', 'iana'], [631, 'both', 'IPP / CUPS printing', 'iana'], [1900, 'udp', 'SSDP / UPnP discovery', 'iana'],
  [2181, 'tcp', 'Apache ZooKeeper client port', 'common'], [2888, 'tcp', 'Apache ZooKeeper peer port', 'common'], [3888, 'tcp', 'Apache ZooKeeper leader-election port', 'common'],
  [5022, 'tcp', 'Microsoft SQL Server database-mirroring / availability-group endpoint', 'common'], [5353, 'udp', 'mDNS (multicast DNS)', 'iana'],
  [8081, 'tcp', 'HTTP alternate (application or admin interface)', 'common'], [9090, 'tcp', 'Prometheus server', 'common'], [9093, 'tcp', 'Prometheus Alertmanager', 'common'], [9094, 'both', 'Alertmanager cluster / Kafka alternate', 'common'],
  [9104, 'tcp', 'Prometheus mysqld_exporter', 'common'], [9121, 'tcp', 'Prometheus redis_exporter', 'common'], [9187, 'tcp', 'Prometheus postgres_exporter', 'common'], [9308, 'tcp', 'Prometheus kafka_exporter', 'common'],
  [9100, 'tcp', 'Prometheus node_exporter', 'common'], [10050, 'tcp', 'Zabbix agent', 'iana'], [10051, 'tcp', 'Zabbix server / trapper', 'iana'], [33060, 'tcp', 'MySQL X Protocol (mysqlx)', 'iana'],
  [3306, 'tcp', 'MySQL / MariaDB', 'iana'], [5432, 'tcp', 'PostgreSQL', 'iana'], [6379, 'tcp', 'Redis', 'iana'], [27017, 'tcp', 'MongoDB', 'common'], [9200, 'tcp', 'Elasticsearch HTTP', 'common'], [9300, 'tcp', 'Elasticsearch transport', 'common'],
  [8123, 'tcp', 'ClickHouse HTTP', 'common'], [9000, 'tcp', 'ClickHouse native protocol / PHP-FPM (both commonly use it)', 'common'], [9092, 'tcp', 'Apache Kafka broker', 'common'], [8443, 'tcp', 'HTTPS alternate', 'common'], [8080, 'tcp', 'HTTP alternate', 'iana'],
].map(([port, proto, name, basis]) => ({ port, proto, name, basis }));
// Ports in these ranges are handed out automatically by the OS (outbound connections, helper sockets). Linux default 32768-60999; the IANA dynamic range is 49152-65535 (macOS, Windows).
const EPHEMERAL = [32768, 65535];
const MIN_FAMILY = (p) => String(p || '').replace(/6$/, '');

const registryFor = (port, proto) => REGISTRY.find((r) => r.port === port && (r.proto === 'both' || r.proto === MIN_FAMILY(proto))) || null;

/** -> { state: 'process' | 'registry_hint' | 'unidentified', name, process, hint, basis, evidence[], next_steps[] }
 *  l: { port, proto, process, pid }. A process is evidence. A registry entry is a hint. Neither -> "Unidentified service" with the evidence we have and what would identify it. */
function identify(l) {
  const port = Number(l.port); const family = MIN_FAMILY(l.proto); const reg = registryFor(port, l.proto); const proc = String(l.process || '').trim();
  const ephemeral = port >= EPHEMERAL[0] && port <= EPHEMERAL[1];
  const evidence = [`Listening on ${port}/${family}.`];
  if (proc) evidence.push(`The agent mapped the socket to process ${proc}${Number(l.pid) ? ` (pid ${Number(l.pid)})` : ''}.`);
  else evidence.push('The agent did not map this socket to a process (it may lack permission, or the process exited before it looked).');
  const hint = reg ? { name: reg.name, basis: reg.basis === 'iana' ? 'IANA service-name registry' : 'common default of that product, not a registration', text: `Port ${port}/${family} is ${reg.basis === 'iana' ? 'registered for' : 'commonly used by'} ${reg.name}. This is a hint from the port number only.` } : null;
  if (proc) return { state: 'process', name: proc, process: proc, hint, basis: 'process reported by the agent', evidence, next_steps: [] };
  if (hint) return { state: 'registry_hint', name: `${reg.name} (hint)`, process: '', hint, basis: hint.basis, evidence: [...evidence, hint.text], next_steps: steps(l, true) };
  if (ephemeral) evidence.push(`${port} is in the operating system's dynamic port range (${EPHEMERAL[0]}-${EPHEMERAL[1]}), where programs are often given a port automatically. That does not say which program, or whether it is expected.`);
  else evidence.push(`${port}/${family} is not in the built-in service registry.`);
  return { state: 'unidentified', name: 'Unidentified service', process: '', hint: null, basis: 'no process and no registry entry', evidence, next_steps: steps(l, false) };
}
function steps(l, hinted) {
  const family = MIN_FAMILY(l.proto); const port = Number(l.port);
  return [`On the host, find the owner: Linux \`ss -${family === 'udp' ? 'ulpn' : 'tlpn'} 'sport = :${port}'\`, macOS \`sudo lsof -nP -i ${family.toUpperCase()}:${port}\`, Windows \`Get-NetTCPConnection -LocalPort ${port}\` then \`Get-Process -Id <pid>\`.`,
    'Run the agent with permission to read socket owners (root / administrator), so the next snapshot names the process.', hinted ? 'Confirm the hint against the process name and the package or service that installed it.' : 'Compare with what the host is for; if it is intended, approve it in Approved ports policy with a reason, otherwise ask its owner.'];
}

/** The bind address as evidence, not as reachability. kind: loopback | wildcard_ipv4 | wildcard_ipv6 | interface */
function bindOf(ip) {
  const s = String(ip == null ? '' : ip).trim().toLowerCase();
  if (s === '0.0.0.0') return { kind: 'wildcard_ipv4', address: '0.0.0.0', text: 'All IPv4 interfaces (0.0.0.0). Reachable from any network this host is attached to, unless a firewall or network path blocks it; not shown to be reachable from the internet.' };
  if (s === '::' || s === '[::]') return { kind: 'wildcard_ipv6', address: '::', text: 'All IPv6 interfaces (::). On most systems this socket also accepts IPv4 unless IPv6-only is set. Reachability beyond this host is not known.' };
  if (s === '' || s === '*') return { kind: 'wildcard_ipv4', address: s || '*', text: 'All interfaces (the agent reported a wildcard bind without an address family). Reachability beyond this host is not known.' };
  if (/^127\./.test(s) || s === '::1' || s === '::ffff:127.0.0.1') return { kind: 'loopback', address: s, text: 'Loopback only: reachable from this host itself, not from the network.' };
  if (net.isIP(s)) return { kind: 'interface', address: s, text: `A single interface address (${s}). Reachable from networks that can reach that address; firewalls and routing are not known.` };
  return { kind: 'interface', address: s, text: `Bound to ${s}.` };
}
/** legacy exposure vocabulary used by the filters and charts */
const legacyExposure = (kind) => (kind === 'loopback' ? 'localhost' : kind === 'interface' ? 'interface' : 'all-interfaces');

/** what a stored row means. TCP LISTEN is a listening socket; a UDP row is a bound socket (UDP has no listen state); anything else is a connection, never a local open port. */
function socketState(l) {
  const state = String(l.state || 'LISTEN').toUpperCase(); const family = MIN_FAMILY(l.proto);
  const remote = String(l.remote_ip || '').trim(); const rport = Number(l.remote_port || 0);
  if (state !== 'LISTEN') return { kind: 'connection', label: `${state} connection`, local_listener: false };
  if (rport > 0 || (remote && !['0.0.0.0', '::', '*'].includes(remote))) return { kind: 'inconsistent', label: 'marked LISTEN but has a remote peer', local_listener: false };
  return family === 'udp' ? { kind: 'udp_bound', label: 'UDP socket bound and waiting (UDP has no listen state)', local_listener: true } : { kind: 'listening', label: 'TCP LISTEN', local_listener: true };
}

/** Rows of the same socket collapse: the same (asset, protocol, address, port) from one snapshot's duplicates or an agent that lists a socket once per file descriptor. Processes and pids are merged, never dropped. */
function dedupe(rows) {
  const by = new Map();
  for (const r of rows) {
    const k = [r.asset_id, MIN_FAMILY(r.proto) + (String(r.proto).endsWith('6') ? '6' : ''), String(r.ip || ''), r.port].join('|');
    const g = by.get(k);
    if (!g) { by.set(k, { ...r, pids: Number(r.pid) ? [Number(r.pid)] : [], processes: r.process ? [r.process] : [] }); continue; }
    if (Number(r.pid) && !g.pids.includes(Number(r.pid))) g.pids.push(Number(r.pid));
    if (r.process && !g.processes.includes(r.process)) g.processes.push(r.process);
    if (String(r.ts) > String(g.ts)) g.ts = r.ts;
  }
  return [...by.values()];
}
/** The same program listening on 0.0.0.0 and :: of one port is ONE listener on two address families (dual stack), shown once. Different programs stay separate rows. */
function consolidate(rows) {
  const out = []; const idx = new Map();
  for (const r of dedupe(rows)) {
    const kind = bindOf(r.ip).kind; const owner = (r.processes[0] || '') + '|' + [...r.pids].sort().join(',');
    if (kind === 'wildcard_ipv4' || kind === 'wildcard_ipv6') {
      const k = [r.asset_id, MIN_FAMILY(r.proto), r.port, owner].join('|'); const g = idx.get(k);
      if (g && g.kinds.has(kind) === false) { g.kinds.add(kind); g.binds.push(r.ip); if (String(r.ts) > String(g.ts)) g.ts = r.ts; continue; }
      if (!g) { const row = { ...r, binds: [r.ip], kinds: new Set([kind]) }; idx.set(k, row); out.push(row); continue; }
    }
    out.push({ ...r, binds: [r.ip], kinds: new Set([kind]) });
  }
  return out.map((r) => { const { kinds, ...rest } = r; return { ...rest, dual_stack: kinds.size > 1 }; });
}

/** snapshot freshness: the agent sends a snapshot about every 5 minutes; older than STALE means the list below may not describe the host now */
const STALE_MIN = 60;
function freshness(ts, nowMs) {
  const t = Date.parse(String(ts || '').replace(' ', 'T') + (/[zZ]$|[+-]\d\d:?\d\d$/.test(String(ts || '')) ? '' : 'Z'));
  if (!Number.isFinite(t)) return { state: 'unknown', age_min: null, text: 'Snapshot time not recorded.' };
  const age = Math.max(0, Math.round((nowMs - t) / 60000));
  return age > STALE_MIN ? { state: 'stale', age_min: age, text: `The newest socket snapshot from this host is ${age} min old; the port may no longer be open.` } : { state: 'fresh', age_min: age, text: `Snapshot taken ${age} min ago.` };
}

module.exports = { REGISTRY, identify, bindOf, legacyExposure, socketState, dedupe, consolidate, freshness, registryFor, STALE_MIN };
