'use strict';
// Network ports: what each asset is listening on (latest inventory.process snapshot per asset), assessed against a
// built-in reference of well-known services plus analyst-approved ports. This is a *recommendation* engine over
// listener data only: it cannot see firewalls/NAT, so "exposed" means "bound beyond loopback", not "reachable from the internet".
const ch = require('../ch');
const audit = require('../audit');
const PI = require('../portinfo');

// stance: expected = normal when the host has that role; sensitive = should be limited to a private network / loopback;
//         avoid = legacy or clear-text/unauthenticated, recommend closing or replacing.
const KB = [
  [20, 'tcp', 'FTP data', 'avoid', 'Clear-text file transfer.', 'Use SFTP/FTPS and close FTP.'],
  [21, 'tcp', 'FTP', 'avoid', 'Credentials and data cross the network in clear text.', 'Replace with SFTP/FTPS; close port 21.'],
  [22, 'tcp', 'SSH', 'expected', 'Standard remote administration.', 'Keep open only for admin networks/bastions; key auth, no root login.'],
  [23, 'tcp', 'Telnet', 'avoid', 'Clear-text remote shell.', 'Disable telnet; use SSH.'],
  [25, 'tcp', 'SMTP', 'sensitive', 'Open relays are abused for spam.', 'Open only on mail servers; loopback elsewhere.'],
  [53, 'both', 'DNS', 'expected', 'Needed on resolvers/authoritative servers.', 'Open only on DNS servers; restrict recursion to your networks.'],
  [67, 'udp', 'DHCP server', 'sensitive', 'Rogue DHCP risk.', 'Only on DHCP servers, internal interfaces.'],
  [69, 'udp', 'TFTP', 'avoid', 'Unauthenticated file transfer.', 'Disable unless needed for PXE on an isolated VLAN.'],
  [80, 'tcp', 'HTTP', 'expected', 'Plain-text web.', 'Allowed on web servers; redirect to HTTPS.'],
  [110, 'tcp', 'POP3', 'avoid', 'Clear-text mail retrieval.', 'Use POP3S (995) or IMAPS.'],
  [111, 'both', 'rpcbind', 'avoid', 'RPC portmapper, frequent amplification/recon target.', 'Disable unless NFS is required; firewall it.'],
  [123, 'udp', 'NTP', 'expected', 'Time sync.', 'Open on time servers only; clients need outbound only.'],
  [135, 'tcp', 'MS RPC', 'avoid', 'Windows RPC endpoint mapper.', 'Block at the host/network firewall.'],
  [137, 'udp', 'NetBIOS name', 'avoid', 'Legacy name service.', 'Disable NetBIOS over TCP/IP.'],
  [139, 'tcp', 'NetBIOS session', 'avoid', 'Legacy SMB transport.', 'Disable; use SMB over 445 on internal networks only.'],
  [143, 'tcp', 'IMAP', 'sensitive', 'Clear-text unless STARTTLS enforced.', 'Prefer IMAPS (993).'],
  [161, 'udp', 'SNMP', 'avoid', 'v1/v2c use community strings in clear text.', 'Use SNMPv3, restrict sources, or disable.'],
  [389, 'tcp', 'LDAP', 'sensitive', 'Clear-text directory access.', 'Use LDAPS/StartTLS; internal networks only.'],
  [443, 'tcp', 'HTTPS', 'expected', 'Encrypted web.', 'Allowed on web/API servers; keep TLS current.'],
  [445, 'tcp', 'SMB', 'avoid', 'Frequent ransomware/worm vector.', 'Do not expose beyond file-server networks; patch and disable SMBv1.'],
  [465, 'tcp', 'SMTPS', 'expected', 'Mail submission over TLS.', 'Mail servers only.'],
  [514, 'both', 'rsh/syslog', 'avoid', 'rsh is unauthenticated; syslog is unencrypted.', 'Disable rsh; use TLS syslog (6514).'],
  [587, 'tcp', 'SMTP submission', 'expected', 'Authenticated mail submission.', 'Mail servers only.'],
  [631, 'tcp', 'CUPS/IPP', 'sensitive', 'Printing service, rarely needed on servers.', 'Disable on servers.'],
  [636, 'tcp', 'LDAPS', 'expected', 'Directory over TLS.', 'Directory servers only.'],
  [873, 'tcp', 'rsync', 'sensitive', 'Often unauthenticated.', 'Restrict to backup networks or use rsync over SSH.'],
  [993, 'tcp', 'IMAPS', 'expected', 'Encrypted mail access.', 'Mail servers only.'],
  [995, 'tcp', 'POP3S', 'expected', 'Encrypted mail retrieval.', 'Mail servers only.'],
  [1433, 'tcp', 'MS SQL Server', 'sensitive', 'Database exposed beyond the app tier.', 'Bind to private interface/firewall to app servers.'],
  [1521, 'tcp', 'Oracle DB', 'sensitive', 'Database listener.', 'Restrict to app servers.'],
  [2049, 'both', 'NFS', 'sensitive', 'Network file system.', 'Restrict exports to specific hosts.'],
  [2375, 'tcp', 'Docker API (no TLS)', 'avoid', 'Unauthenticated root-equivalent control of the host.', 'Never expose; use the unix socket or TLS-authenticated 2376.'],
  [2376, 'tcp', 'Docker API (TLS)', 'sensitive', 'Remote Docker control.', 'Restrict to admin hosts with client certs.'],
  [2379, 'tcp', 'etcd client', 'sensitive', 'Holds cluster secrets.', 'Only control-plane nodes, mutual TLS.'],
  [2380, 'tcp', 'etcd peer', 'sensitive', 'Cluster replication.', 'Only control-plane nodes.'],
  [3000, 'tcp', 'Dev web / Grafana', 'sensitive', 'Commonly dev servers or dashboards.', 'Place behind an authenticated reverse proxy.'],
  [3306, 'tcp', 'MySQL/MariaDB', 'sensitive', 'Database exposed beyond the app tier.', 'Bind to 127.0.0.1 or a private interface; firewall to app servers.'],
  [3389, 'tcp', 'RDP', 'avoid', 'Heavily brute-forced.', 'Do not expose; use VPN/bastion with MFA.'],
  [4369, 'tcp', 'Erlang EPMD', 'sensitive', 'RabbitMQ/CouchDB clustering.', 'Cluster members only.'],
  [5432, 'tcp', 'PostgreSQL', 'sensitive', 'Database exposed beyond the app tier.', 'Bind to private interface; restrict in pg_hba.conf.'],
  [5601, 'tcp', 'Kibana', 'sensitive', 'Admin UI.', 'Behind authenticated proxy only.'],
  [5672, 'tcp', 'AMQP', 'sensitive', 'Message broker.', 'App networks only.'],
  [5900, 'tcp', 'VNC', 'avoid', 'Weak or no authentication.', 'Tunnel via SSH or disable.'],
  [5984, 'tcp', 'CouchDB', 'sensitive', 'Database/admin API.', 'Private network only.'],
  [6379, 'tcp', 'Redis', 'avoid', 'Unauthenticated by default; remote code execution history.', 'Bind to loopback or private interface, require auth/TLS.'],
  [6443, 'tcp', 'Kubernetes API', 'sensitive', 'Cluster control plane.', 'Restrict to admin and node networks.'],
  [8080, 'tcp', 'HTTP alt / app server', 'sensitive', 'Often an app/admin server without TLS.', 'Front with a TLS reverse proxy or bind to loopback.'],
  [8443, 'tcp', 'HTTPS alt', 'expected', 'Alternative TLS web port.', 'Confirm the service is intended.'],
  [9000, 'tcp', 'PHP-FPM / app', 'sensitive', 'FastCGI is unauthenticated.', 'Bind to loopback or a unix socket.'],
  [9042, 'tcp', 'Cassandra', 'sensitive', 'Database.', 'Private network only.'],
  [9092, 'tcp', 'Kafka', 'sensitive', 'Message broker.', 'Private network, enable TLS/SASL.'],
  [9100, 'tcp', 'Prometheus node_exporter', 'sensitive', 'Exposes host metrics without auth.', 'Restrict to the monitoring server.'],
  [9200, 'tcp', 'Elasticsearch', 'avoid', 'Frequently exposed without auth.', 'Private network only with auth and TLS.'],
  [9300, 'tcp', 'Elasticsearch transport', 'sensitive', 'Node-to-node traffic.', 'Cluster members only.'],
  [10250, 'tcp', 'Kubelet API', 'sensitive', 'Node control API.', 'Authn/authz on; control-plane access only.'],
  [11211, 'both', 'Memcached', 'avoid', 'No auth; UDP amplification abuse.', 'Bind to loopback; disable UDP.'],
  [15672, 'tcp', 'RabbitMQ management', 'sensitive', 'Admin UI.', 'Authenticated proxy / admin network only.'],
  [27017, 'tcp', 'MongoDB', 'avoid', 'Historically exposed without auth.', 'Bind to private interface, enable auth/TLS.'],
].map(([port, proto, service, stance, why, action]) => ({ port, proto, service, stance, why, action }));

const kbFor = (port, proto) => KB.find((k) => k.port === port && (k.proto === 'both' || proto.startsWith(k.proto)));
const isLoop = (ip) => /^127\./.test(ip) || ip === '::1' || ip === '::ffff:127.0.0.1';
const isWild = (ip) => ip === '0.0.0.0' || ip === '::' || ip === '' || ip === '*';
const exposure = (ip) => PI.legacyExposure(PI.bindOf(ip).kind);
const RANK = { risky: 5, review: 4, unknown: 3, expected: 2, approved: 1, local: 0 };

/** POLICY only: does the estate expect this listener? Identity (what it is) is portinfo.identify and is shown separately. `policy.rule` names the rule that produced the verdict. */
function assess(l, approved) {
  const proto = l.proto.startsWith('udp') ? 'udp' : 'tcp'; const k = kbFor(l.port, l.proto); const exp = exposure(l.ip); const id = PI.identify(l);
  const ap = approved.find((a) => (a.asset_id === '*' || a.asset_id === l.asset_id) && a.port === l.port && (a.proto === proto || a.proto === 'any'));
  const base = { service: k ? k.service : id.name, known: !!k, identity: id };
  const done = (verdict, recommendation, why, rule) => ({ ...base, verdict, recommendation, why, policy: { verdict, rule } });
  if (ap) return done('approved', `Approved by ${ap.created_by}: ${ap.reason}`, 'Matches an approved-port policy entry.', `Approved-port policy entry for ${ap.asset_id === '*' ? 'all hosts' : 'this host'}, ${ap.proto}/${ap.port}, set by ${ap.created_by}.`);
  if (exp === 'localhost') return done('local', 'Loopback only: not reachable from the network. No action.', 'Bound to 127.0.0.1/::1.', 'Loopback rule: a listener bound to 127.0.0.0/8 or ::1 is not network-reachable.');
  if (k && k.stance === 'avoid') return done('risky', k.action, k.why, `Built-in reference: ${k.port}/${k.proto === 'both' ? 'tcp+udp' : k.proto} (${k.service}) is rated "avoid", and the listener is bound beyond loopback.`);
  if (k && k.stance === 'sensitive') return done('review', k.action, k.why, `Built-in reference: ${k.port}/${k.proto === 'both' ? 'tcp+udp' : k.proto} (${k.service}) is rated "sensitive", and the listener is bound beyond loopback.`);
  if (k) return done('expected', k.action, k.why, `Built-in reference: ${k.port}/${k.proto === 'both' ? 'tcp+udp' : k.proto} (${k.service}) is rated "expected".`);
  const none = 'No approved-port entry and no built-in reference stance for this port, so the policy has no opinion. That is a gap in the policy, not a finding about the listener.';
  return done('unknown', id.state === 'unidentified' ? 'Identify the owner first (see the steps), then approve it with a reason if intended, otherwise ask its owner or close it.' : l.port < 1024 ? 'Unreferenced privileged port: confirm the owning service is intended, or close it.' : 'Verify the owner and purpose; approve it in the policy if intended, otherwise close it.', 'Not in the built-in reference.', none);
}

const demoCond = (q) => (q.demo === 'hide' ? 'AND a.synthetic = 0' : q.demo === 'only' ? 'AND a.synthetic = 1' : '');
async function approvedPorts() {
  return (await ch.query('SELECT asset_id, proto, port, reason, created_by, created_ts FROM siem.port_policy FINAL WHERE removed = 0 ORDER BY created_ts DESC LIMIT 2000')).map((r) => ({ ...r, port: Number(r.port) }));
}
async function listeners(q) {
  const params = {}; let asset = '';
  if (q.asset) { params.f_asset = String(q.asset).slice(0, 200); asset = 'AND c.asset_id = {f_asset:String}'; }
  // latest snapshot per asset, only if it is recent (a silent agent must not keep showing ports as "open"). Only LISTEN rows with no remote peer are local listeners:
  // an established or other connection is never a local open port.
  const rows = await ch.query(`SELECT c.asset_id AS asset_id, a.hostname AS hostname, a.synthetic AS synthetic, c.proto AS proto, c.local_ip AS ip, c.local_port AS port,
      c.pid AS pid, c.process AS process, c.ts AS ts, c.state AS state, c.remote_ip AS remote_ip, c.remote_port AS remote_port, c.snapshot_id AS snapshot_id
    FROM siem.connections AS c
    INNER JOIN (SELECT asset_id, argMax(snapshot_id, ts) AS snapshot_id FROM siem.connections WHERE ts > now() - INTERVAL 24 HOUR GROUP BY asset_id) AS s ON c.asset_id = s.asset_id AND c.snapshot_id = s.snapshot_id
    LEFT JOIN (SELECT asset_id, anyLast(hostname) AS hostname, max(synthetic) AS synthetic FROM siem.assets GROUP BY asset_id) AS a ON a.asset_id = c.asset_id
    WHERE c.state = 'LISTEN' AND c.remote_port = 0 ${asset} ${demoCond(q)} ORDER BY c.asset_id, c.local_port LIMIT 20000`, params);
  // identical rows (one socket listed twice in a snapshot) collapse; tcp and tcp6 stay separate bind addresses here (the dashboard shows a dual-stack pair once)
  return PI.dedupe(rows.map((r) => ({ ...r, port: Number(r.port), pid: Number(r.pid), synthetic: Number(r.synthetic || 0) }))).map(({ pids, processes, ...r }) => ({ ...r, process: r.process || processes[0] || '' }));
}
/** first and last time each listener was seen within the retention of the connection snapshots (7 days). Optional: when it cannot be read the page says so. */
async function history(q) {
  const params = {}; let asset = '';
  if (q.asset) { params.f_asset = String(q.asset).slice(0, 200); asset = 'AND asset_id = {f_asset:String}'; }
  const rows = await ch.query(`SELECT asset_id, proto, local_ip AS ip, local_port AS port, toString(min(ts)) AS first_ts, toString(max(ts)) AS last_ts, uniqExact(snapshot_id) AS snapshots
    FROM siem.connections WHERE state = 'LISTEN' AND remote_port = 0 AND ts > now() - INTERVAL 7 DAY ${asset} GROUP BY asset_id, proto, ip, port LIMIT 50000`, params);
  return new Map(rows.map((r) => [`${r.asset_id}|${r.proto}|${r.ip}|${Number(r.port)}`, r]));
}

module.exports = (app, h) => {
  app.get('/dashboards/ports', ...h('read', async (req) => {
    const q = req.query; const nowMs = Date.now();
    const [raw, approved, hist] = await Promise.all([listeners(q), approvedPorts(), history(q).catch((e) => { console.error('ports history unreadable:', String(e.message).slice(0, 200)); return null; })]);
    const all = PI.consolidate(raw);                   // one row per listener: the same program on 0.0.0.0 and :: is one dual-stack listener
    const enrich = (l) => {
      const b = PI.bindOf(l.ip); const h = hist && l.binds.map((ip) => hist.get(`${l.asset_id}|${l.proto}|${ip}|${l.port}`)).filter(Boolean);
      const first = h && h.length ? h.map((x) => x.first_ts).sort()[0] : ''; const last = h && h.length ? h.map((x) => x.last_ts).sort().pop() : '';
      return { exposure: exposure(l.ip), bind: { ...b, addresses: l.binds, dual_stack: l.dual_stack }, socket: PI.socketState(l), snapshot: PI.freshness(l.ts, nowMs), pids: l.pids, processes: l.processes,
        observed: hist ? { first: first || '', last: last || '', note: 'Within the 7 days of socket snapshots the platform keeps.' } : { first: '', last: '', note: 'The 7-day socket history could not be read, so first and last observed times are not shown.' },
        user: { value: '', note: 'Not collected: the agent maps a socket to a process name and pid, not to the account that runs it.' } };
    };
    let rows = all.map((l) => ({ ...l, ...enrich(l), ...assess(l, approved) }));
    const count = (arr, f) => { const m = {}; arr.forEach((x) => { const k = f(x); m[k] = (m[k] || 0) + 1; }); return m; };
    const assets = {}; rows.forEach((r) => { const a = (assets[r.asset_id] ||= { asset_id: r.asset_id, hostname: r.hostname || r.asset_id, synthetic: r.synthetic, total: 0, exposed: 0, risky: 0, review: 0, unknown: 0, score: 0 }); a.total++; if (r.exposure !== 'localhost') a.exposed++; if (['risky', 'review', 'unknown'].includes(r.verdict)) a[r.verdict]++; a.score += { risky: 10, review: 4, unknown: 2 }[r.verdict] || 0; });
    const topPorts = Object.entries(count(rows, (r) => `${r.port}/${r.proto.replace(/6$/, '')}`)).map(([k, n]) => ({ k, n, label: `${k} ${(rows.find((r) => `${r.port}/${r.proto.replace(/6$/, '')}` === k) || {}).service || ''}` })).sort((a, b) => b.n - a.n).slice(0, 12);
    const kpis = { listeners: rows.length, assets: Object.keys(assets).length, distinct_ports: new Set(rows.map((r) => r.port)).size, exposed: rows.filter((r) => r.exposure !== 'localhost').length, risky: rows.filter((r) => r.verdict === 'risky').length, review: rows.filter((r) => r.verdict === 'review').length, unknown: rows.filter((r) => r.verdict === 'unknown').length, approved: rows.filter((r) => r.verdict === 'approved').length, local_only: rows.filter((r) => r.exposure === 'localhost').length };
    // filters applied only to the table (charts/KPIs describe the whole estate)
    const idf = String(q.identity || ''); const verdict = String(q.verdict || ''); const exp = String(q.exposure || ''); const proto = String(q.proto || ''); const text = String(q.q || '').toLowerCase(); const port = parseInt(q.port, 10);
    rows = rows.filter((r) => (!idf || r.identity.state === idf) && (!verdict || r.verdict === verdict) && (!exp || r.exposure === exp) && (!proto || r.proto.replace(/6$/, '') === proto) && (!port || r.port === port) && (!text || `${r.hostname} ${r.service} ${r.process} ${r.port}`.toLowerCase().includes(text)));
    rows.sort((a, b) => RANK[b.verdict] - RANK[a.verdict] || a.port - b.port);
    const seen = {}; const reference = KB.map((k) => ({ ...k, hosts: 0 }));
    all.forEach((l) => { const k = kbFor(l.port, l.proto); if (k) { const key = k.port + k.proto + l.asset_id; if (!seen[key]) { seen[key] = 1; reference.find((r) => r.port === k.port && r.proto === k.proto).hosts++; } } });
    return { kpis, verdicts: Object.entries(count(all.map((l) => ({ v: assess(l, approved).verdict })), (x) => x.v)).map(([k, n]) => ({ k, n })),
      exposure: Object.entries(count(all, (l) => exposure(l.ip))).map(([k, n]) => ({ k, n })), protocols: Object.entries(count(all, (l) => l.proto.replace(/6$/, ''))).map(([k, n]) => ({ k, n })),
      topPorts, assets: Object.values(assets).sort((a, b) => b.score - a.score || b.total - a.total), rows: rows.slice(0, 500), truncated: rows.length > 500, reference, policy: approved,
      newest: all.reduce((m, r) => (r.ts > m ? r.ts : m), ''), stale_snapshots: rows.filter((r) => r.snapshot.state === 'stale').length, identity: Object.entries(count(rows, (r) => r.identity.state)).map(([k, n]) => ({ k, n })) };
  }));

  app.post('/ports/policy', ...h('allowlist', async (req) => {
    const b = req.body || {}; const port = parseInt(b.port, 10); const proto = ['tcp', 'udp', 'any'].includes(b.proto) ? b.proto : null; const asset = String(b.asset_id || '*').slice(0, 200);
    if (!(port >= 1 && port <= 65535) || !proto) return { __status: 400, error: 'port (1-65535) and proto (tcp|udp|any) required' };
    if (b.remove !== true && !String(b.reason || '').trim()) return { __status: 400, error: 'a reason is required to approve a port' };
    await ch.insert('port_policy', [{ asset_id: asset, proto, port, reason: String(b.reason || '').slice(0, 500), created_by: req.user.name, created_ts: ch.ts(new Date()), removed: b.remove === true ? 1 : 0 }]);
    audit.log(req, b.remove ? 'ports.policy.remove' : 'ports.policy.approve', `${asset}:${proto}/${port}`, b.reason || '');
    return { ok: true };
  }));
};
module.exports.KB = KB;
module.exports.helpers = { listeners, approvedPorts, assess, exposure, history };
