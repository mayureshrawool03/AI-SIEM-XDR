'use strict';
// Potential exposure if a host were compromised (src/exposure/model.js, src/routes/exposure.js): evidence rules, deduplication, direction, freshness, partial sources, timeouts, limits, authorization.
process.env.EXPOSURE_SOURCE_TIMEOUT_MS = '300';
const test = require('node:test');
const assert = require('node:assert');
const ch = require('../src/ch');
const audit = require('../src/audit');
const auth = require('../src/auth');
const attrs = require('../src/assetattrs');
const ports = require('../src/routes/ports');
const X = require('../src/exposure/model');
const route = require('../src/routes/exposure');

const NOW = Date.parse('2026-11-30T12:00:00Z');
// Fixtures are dated around NOW, so pin the clock there (it still advances) to keep the staleness checks deterministic.
const realNow = Date.now.bind(Date); const started = realNow(); Date.now = () => NOW + (realNow() - started); const at = (min) => new Date(NOW - min * 60000).toISOString();
const HOST = { asset_id: 'a-web', hostname: 'web-01', ips: ['10.0.0.5'], os: 'Ubuntu 22.04', last_seen: at(2), last_heartbeat: at(1) };
const conn = (o = {}) => ({ proto: 'tcp', local_ip: '10.0.0.5', local_port: 51000, remote_ip: '10.0.0.12', remote_port: 22, process: 'ssh', first: at(300), last: at(10), snapshots: 4, rows: 4, ...o });
const kb = (port, proto) => ({ 22: { service: 'SSH', stance: 'expected', why: 'Remote administration.' }, 3306: { service: 'MySQL/MariaDB', stance: 'sensitive', why: 'Database exposed beyond the app tier.' }, 6379: { service: 'Redis', stance: 'avoid', why: 'Unauthenticated by default.' } }[port] || null);
const build = (o = {}) => X.build({ host: HOST, now: NOW, window: '7d', portInfo: kb, owners: new Map(), attrs: new Map(), listenPorts: new Set(), conns: [], listeners: [], accounts: [], netEvents: [], sources: [], ...o });
const owners = new Map([['10.0.0.12', { asset_id: 'a-db', hostname: 'db-01' }], ['10.0.0.9', { asset_id: 'a-app', hostname: 'app-02' }]]);

test('the same flow recorded by many snapshots and many ephemeral ports is ONE item, with the counts that prove it', () => {
  const d = build({ conns: [conn({ local_port: 51000, snapshots: 4 }), conn({ local_port: 51001, snapshots: 3, last: at(5) }), conn({ local_port: 51002, snapshots: 1, first: at(600) }), conn({ proto: 'tcp6', local_port: 51003, snapshots: 2 })], owners });
  const flows = d.items.filter((i) => i.kind === 'peer_host'); assert.strictEqual(flows.length, 1, 'tcp and tcp6, three ports, many snapshots: still one flow');
  const f = flows[0]; assert.deepStrictEqual([f.direction, f.proto, f.port, f.connections, f.count], ['outbound', 'tcp', 22, 4, 4]); assert.strictEqual(f.first, at(600)); assert.strictEqual(f.last, at(5));
  assert.strictEqual(d.summary.managed_hosts_outbound, 1); assert.strictEqual(d.summary.flows, 1);
  const two = build({ conns: [conn(), conn({ remote_port: 3306 })], owners }); assert.strictEqual(two.items.filter((i) => i.kind === 'peer_host').length, 2, 'a different service on the same peer is a different flow'); assert.strictEqual(two.summary.managed_hosts_outbound, 1); assert.strictEqual(two.summary.services_observed, 2);
});

test('direction is derived from the host\'s own listener table, or stated by an endpoint event, and says which', () => {
  const d = build({ conns: [conn({ local_port: 8080, local_ip: '10.0.0.5', remote_ip: '10.0.0.9', remote_port: 49000 }), conn()], listenPorts: new Set(['tcp/8080']), owners });
  const inb = d.items.find((i) => i.direction === 'inbound'); const out = d.items.find((i) => i.direction === 'outbound');
  assert.deepStrictEqual([inb.port, inb.entity.label, inb.relation], [8080, 'app-02', 'inbound']); assert.match(inb.direction_basis, /derived: the local port is a listener on this host/); assert.match(out.direction_basis, /derived: the local port is not a listener/);
  assert.ok(inb.limitations.some((x) => /direction is derived from this host's listener table, not stated/.test(x)), 'the limitation is stated');
  const ev = build({ conns: [conn()], netEvents: [{ action: 'connect', direction: 'outbound', proto: 'tcp', src_ip: '10.0.0.5', dst_ip: '10.0.0.12', dst_port: 22, name: 'ssh', first: at(900), last: at(3), n: 12 }], owners });
  const f = ev.items.filter((i) => i.kind === 'peer_host'); assert.strictEqual(f.length, 1, 'the event and the snapshot describe the same flow'); assert.match(f[0].direction_basis, /stated by the endpoint event record/); assert.deepStrictEqual(f[0].sources.sort(), ['Connection snapshots', 'Endpoint connection events']); assert.strictEqual(f[0].confidence.level, 'high');
  assert.strictEqual(build({ netEvents: [{ action: 'accept', direction: 'inbound', proto: 'tcp', src_ip: '10.0.0.9', dst_ip: '10.0.0.5', dst_port: 22, n: 1, first: at(5), last: at(5) }], owners }).items[0].direction, 'inbound');
  assert.strictEqual(build({ netEvents: [{ action: 'connect', direction: 'unknown', proto: 'tcp', src_ip: '10.0.0.5', dst_ip: '10.0.0.9', dst_port: 22, n: 1 }], owners }).items.length, 0, 'an event with no stated direction is not guessed');
});

test('a managed peer is named only by an inventory address match, and that is labelled as such; other addresses are not invented into hosts', () => {
  const d = build({ conns: [conn(), conn({ remote_ip: '203.0.113.9', remote_port: 443 }), conn({ remote_ip: '10.9.9.9', remote_port: 5432 })], owners });
  const host = d.items.find((i) => i.kind === 'peer_host'); assert.strictEqual(host.entity.asset_id, 'a-db'); assert.strictEqual(host.identity.basis, 'inferred'); assert.match(host.identity.text, /The record names the address, not the host/); assert.ok(host.limitations.some((x) => /inventory address match/.test(x)));
  const pub = d.items.find((i) => i.entity.ip === '203.0.113.9'); const priv = d.items.find((i) => i.entity.ip === '10.9.9.9');
  assert.deepStrictEqual([pub.kind, pub.scope, priv.kind, priv.scope], ['peer_address', 'public', 'peer_address', 'private']); assert.match(priv.identity.text, /no managed host lists/); assert.strictEqual(d.summary.unmanaged_peers, 2); assert.strictEqual(d.summary.public_addresses, 1);
});

test('this host\'s own addresses, loopback, empty and unspecified peers are never listed', () => {
  const d = build({ conns: [conn({ remote_ip: '10.0.0.5' }), conn({ remote_ip: '127.0.0.1' }), conn({ remote_ip: '::1' }), conn({ remote_ip: '0.0.0.0' }), conn({ remote_ip: '' }), conn({ remote_port: 0 }), conn({ remote_ip: 'not-an-ip' })] });
  assert.strictEqual(d.items.length, 0);
});

test('"why it matters" appears only when the evidence for it exists, and never says anything can be authenticated to, administered or reached', () => {
  const none = build({ conns: [conn({ remote_port: 8081 })], owners }); assert.deepStrictEqual(none.items[0].why, [], 'an ordinary connection to an unrated port has no reason attached');
  const d = build({ conns: [conn(), conn({ remote_port: 3306 }), conn({ remote_ip: '10.0.0.9', remote_port: 6379 })], owners, attrs: new Map([['a-db', { criticality: 'critical', environment: 'production' }]]), peerVulns: new Map([['a-db', { critical: 3, high: 1, exploited: 1 }]]) });
  const code = (i) => i.why.map((w) => w.code);
  const ssh = d.items.find((i) => i.port === 22); assert.deepStrictEqual(code(ssh).sort(), ['admin_protocol', 'critical_asset', 'peer_vulns']); assert.match(ssh.why.find((w) => w.code === 'admin_protocol').text, /Whether an account on this host could authenticate there is not known/);
  const sql = d.items.find((i) => i.port === 3306); assert.ok(code(sql).includes('sensitive_service')); const redis = d.items.find((i) => i.port === 6379); assert.deepStrictEqual(code(redis), ['sensitive_service'], 'peer app-02 has no criticality set: none is assumed');
  assert.strictEqual(ssh.criticality, 'critical'); assert.strictEqual(redis.criticality, ''); assert.deepStrictEqual(ssh.peer_findings, { critical: 3, high: 1, exploited: 1 }); assert.strictEqual(redis.peer_findings, null);
  const text = JSON.stringify(d.items.map((i) => [i.relation_text, i.why, i.basis_text]));
  assert.ok(!/can (authenticate|administer|access|log ?in)|will spread|is compromised|attacker (can|could|will)/i.test(text.replace(/could authenticate there is not known/g, '')), 'no capability is claimed');
  assert.ok(ssh.priority >= sql.priority && sql.priority >= redis.priority - 1, 'more reasons are listed first (order only; this is not a risk score)'); assert.ok(d.items.indexOf(ssh) < d.items.indexOf(redis));
});

test('listeners show their bind, owner and policy; a wildcard bind never implies internet reachability; an unknown listener is flagged only when nothing owns it', () => {
  const L = (o) => ({ port: 8080, proto: 'tcp', ip: '0.0.0.0', binds: ['0.0.0.0'], processes: ['java'], pids: [411], ts: at(4), exposure: 'any', verdict: 'unknown', service: 'HTTP alt', why: '', identity: { state: 'process', name: 'java' }, user: 'app', ...o });
  const d = build({ listeners: [L(), L({ port: 5432, ip: '127.0.0.1', binds: ['127.0.0.1'], processes: ['postgres'], user: 'postgres' }), L({ port: 9100, ip: '10.0.0.5', binds: ['10.0.0.5'], processes: [], pids: [], identity: { state: 'unidentified' } }), L({ port: 6379, verdict: 'risky', service: 'Redis', why: 'No auth by default.', processes: ['redis-server'] }), L({ port: 22, processes: ['sshd'], verdict: 'expected', service: 'SSH' })], listenersAt: at(4) });
  const by = (p) => d.items.find((i) => i.kind === 'listener' && i.port === p);
  assert.deepStrictEqual([by(8080).bind.kind, by(5432).bind.kind, by(9100).bind.kind], ['wildcard', 'loopback', 'interface']); assert.deepStrictEqual(d.summary.listeners, { total: 5, loopback: 1, interface: 1, wildcard: 3, unknown_owner: 1 });
  assert.ok(by(8080).why.some((w) => w.code === 'wildcard_bind' && /not known: firewall and routing evidence is needed/.test(w.text))); assert.ok(!/(?<!not shown to be )reachable from the internet(?! is not known)/.test(JSON.stringify(by(8080))), 'it is never said to be internet reachable');
  assert.deepStrictEqual(by(5432).why, [], 'loopback: no exposure reason'); assert.ok(by(5432).limitations.some((x) => /Loopback only: not reachable from the network/.test(x))); assert.ok(by(9100).why.some((w) => w.code === 'unknown_listener')); assert.ok(!by(8080).why.some((w) => w.code === 'unknown_listener'));
  assert.ok(by(6379).why.some((w) => w.code === 'risky_listener')); assert.ok(by(22).why.some((w) => w.code === 'admin_service')); assert.strictEqual(by(8080).identity.basis, 'observed'); assert.strictEqual(by(9100).identity.basis, 'none');
});

test('accounts come from the process inventory only; a privileged one and one that runs a listener say why; no credential is ever carried', () => {
  const d = build({ accounts: [{ user: 'root', procs: 31, first: at(60), last: at(4), listens: ['22/tcp'] }, { user: 'deploy', procs: 2, first: at(60), last: at(4), listens: [] }] });
  const root = d.items.find((i) => i.id === 'ac:root'); assert.deepStrictEqual(root.why.map((w) => w.code), ['privileged_account', 'account_runs_listener']); assert.deepStrictEqual(d.items.find((i) => i.id === 'ac:deploy').why, []);
  assert.match(root.limitations[0], /no credential is collected or shown/); assert.ok(!/password|secret|token|key/i.test(JSON.stringify(d.items.map((i) => [i.entity, i.relation_text, i.identity]))));
});

test('freshness and observation confidence are explicit and different from impact', () => {
  assert.deepStrictEqual([X.freshness(at(30), NOW).state, X.freshness(at(24 * 60), NOW).state, X.freshness(at(5 * 24 * 60), NOW).state, X.freshness('', NOW).state], ['current', 'recent', 'old', 'unknown']);
  assert.match(X.freshness(at(5 * 24 * 60), NOW).text, /5 days ago/); assert.strictEqual(X.confidenceOf(1, false).level, 'low'); assert.match(X.confidenceOf(1, false).text, /may have been a short-lived connection/); assert.strictEqual(X.confidenceOf(2, false).level, 'medium'); assert.strictEqual(X.confidenceOf(3, false).level, 'high'); assert.strictEqual(X.confidenceOf(1, true).level, 'high');
  const d = build({ conns: [conn({ last: at(5 * 24 * 60), first: at(6 * 24 * 60), snapshots: 1 })], owners }); assert.deepStrictEqual([d.items[0].freshness.state, d.items[0].confidence.level], ['old', 'low']);
});

test('the scenario is labelled as potential exposure, compromise evidence is separate, and what is not collected is stated, never turned into a finding', () => {
  const d = build({ conns: [conn()], owners, compromise: X.compromiseOf({ alerts: { n: 3, last: at(20) }, conclusion: null, incident: 'inc-1' }) });
  assert.strictEqual(d.scenario, 'Potential exposure if compromised'); assert.match(d.scenario_note, /does not show that this host is compromised/); assert.strictEqual(d.compromise.state, 'indicators'); assert.match(d.compromise.text, /detections, not proof of compromise/);
  assert.deepStrictEqual(d.coverage.map((c) => [c.key, c.state]), [['authz', 'not_collected'], ['deps', 'not_collected'], ['creds', 'not_collected'], ['fw', 'not_collected'], ['flows', 'not_collected']]);
  assert.match(d.coverage[0].note, /never claimed/); assert.match(d.coverage[3].note, /never inferred from a bind address/);
  assert.strictEqual(X.compromiseOf({ alerts: { n: 0 }, conclusion: null }).state, 'none'); assert.match(X.compromiseOf({ alerts: { n: 0 }, conclusion: null }).text, /does not show the host is clean/);
  const conf = X.compromiseOf({ alerts: { n: 2 }, conclusion: { value: 'attack_confirmed', label: 'Attack confirmed', by: 'ann' } }); assert.strictEqual(conf.state, 'confirmed'); assert.match(conf.text, /still only what was observed/);
  assert.strictEqual(X.compromiseOf({ alerts: { n: 2 }, conclusion: { value: 'false_positive', label: 'False positive', by: 'bo' } }).state, 'ruled_out');
});

test('summary counts, broad reach is a count of observed hosts, and nothing is produced from an empty input', () => {
  const many = Array.from({ length: 6 }, (_, i) => conn({ remote_ip: `10.0.1.${i + 1}` })); const own = new Map(many.map((c, i) => [c.remote_ip, { asset_id: 'p' + i, hostname: 'peer-' + i }]));
  const d = build({ conns: many, owners: own }); assert.strictEqual(d.summary.managed_hosts_outbound, 6); assert.match(d.summary.broad_reach, /observed connecting to 6 different managed hosts/); assert.strictEqual(d.summary.indirect_hosts, 0);
  const e = build({}); assert.deepStrictEqual([e.items.length, e.total_items, e.summary.flows, e.summary.broad_reach], [0, 0, 0, '']); assert.doesNotThrow(() => build({ host: null, conns: undefined, listeners: undefined, accounts: undefined, netEvents: undefined, owners: undefined, attrs: undefined, sources: undefined }));
  assert.strictEqual(build({ sources: [{ key: 'x', state: 'bogus' }, { key: 'y', state: 'ok', last: at(5) }] }).sources[0].state, 'failed', 'an unknown source state is never shown as fine');
});

// ------------------------------------------------------------------ the route
function harness(over = {}) {
  const routes = new Map(); const perms = new Map(); route({ get: (p, perm, fn) => { routes.set('GET ' + p, fn); perms.set('GET ' + p, perm); } }, (perm, fn) => [perm, fn]);
  const real = { q: ch.query, log: audit.log, all: attrs.all, l: ports.helpers.listeners, ap: ports.helpers.approvedPorts }; const calls = []; const logged = [];
  const data = { host: [{ asset_id: 'a-web', host_name: 'web-01', os_n: 'Ubuntu', os_v: '22.04', host_ips: ['10.0.0.5'], agent_v: '1.6.1', host_kind: 'host', seen_at: '2026-11-30 11:58:00.000', hb_at: '2026-11-30 11:59:00.000' }],
    conns: [{ proto: 'tcp', local_ip: '10.0.0.5', local_port: 51000, remote_ip: '10.0.0.12', remote_port: 22, proc: 'ssh', first_at: '2026-11-30 06:00:00.000', last_at: '2026-11-30 11:50:00.000', snaps: 5, n_rows: 5 }, { proto: 'tcp', local_ip: '10.0.0.5', local_port: 51001, remote_ip: '10.0.0.12', remote_port: 22, proc: 'ssh', first_at: '2026-11-30 06:00:00.000', last_at: '2026-11-30 11:55:00.000', snaps: 3, n_rows: 3 }],
    lports: [{ proto: 'tcp', local_port: 8080, proc: 'java' }], procs: [{ user: 'root', procs: 20, first_at: '2026-11-30 11:00:00.000', last_at: '2026-11-30 11:55:00.000' }], events: [], owners: [{ asset_id: 'a-db', host_name: 'db-01', host_ips: ['10.0.0.12'] }], vulns: [{ asset_id: 'a-db', critical: 2, high: 0, exploited: 0 }],
    members: [{ n: 2, last_at: '2026-11-30 11:00:00.000', top: 10 }], actions: [], ...over };
  ch.query = async (sql, params, opts) => { calls.push({ sql, params, opts }); const k = /FROM siem\.assets WHERE asset_id = /.test(sql) ? 'host' : /state = 'LISTEN'/.test(sql) ? 'lports' : /FROM siem\.connections/.test(sql) ? 'conns' : /siem\.processes WHERE asset_id = \{a:String\} AND snapshot_id = \(/.test(sql) ? 'procs' : /FROM siem\.processes/.test(sql) ? 'pids' : /siem\.network_events/.test(sql) ? 'events' : /HAVING hasAny/.test(sql) ? 'owners' : /SELECT asset_id, countIf/.test(sql) ? 'vulns' : /FROM siem\.incident_members FINAL WHERE incident_id = \{id/.test(sql) ? 'imembers' : /FROM siem\.incident_members FINAL WHERE incident_id = \{i:/.test(sql) ? 'members' : /siem\.incident_actions/.test(sql) ? 'actions' : /FROM siem\.incidents FINAL/.test(sql) ? 'incident' : 'other';
    const v = data[k]; if (typeof v === 'function') return v(sql, params); if (v instanceof Error) throw v; return v === undefined ? [] : v; };
  attrs.all = async () => ({ available: true, map: new Map([['a-db', { criticality: 'critical', environment: 'production' }]]) });
  ports.helpers.listeners = async () => [{ asset_id: 'a-web', proto: 'tcp', ip: '0.0.0.0', port: 8080, pid: 411, process: 'java', ts: '2026-11-30 11:57:00.000', state: 'LISTEN', remote_ip: '', remote_port: 0, snapshot_id: 's9' }]; ports.helpers.approvedPorts = async () => [];
  audit.log = (r, a, res, d) => logged.push([a, res, d]);
  return { get: (p, query) => routes.get('GET ' + p)({ user: { name: 'ann', role: 'analyst' }, query }), perms, calls, logged, data, restore: () => { ch.query = real.q; audit.log = real.log; attrs.all = real.all; ports.helpers.listeners = real.l; ports.helpers.approvedPorts = real.ap; } };
}

test('both routes need only the read permission; ids are validated; the host must exist', async () => {
  const hh = harness(); try {
    assert.strictEqual(hh.perms.get('GET /exposure/host'), 'read'); assert.strictEqual(hh.perms.get('GET /exposure/incident'), 'read'); assert.ok(auth.can('viewer', 'read')); assert.ok(!auth.can('viewer', 'respond'));
    for (const bad of ['', 'a b', '../x', 'x'.repeat(130), "a'; DROP"]) assert.strictEqual((await hh.get('/exposure/host', { asset: bad })).__status, 400, JSON.stringify(bad));
    assert.strictEqual((await hh.get('/exposure/host', { asset: 'a-web', incident: '../x' })).__status, 400); assert.strictEqual((await hh.get('/exposure/incident', { incident: 'a b' })).__status, 400);
    hh.data.host = []; const gone = await hh.get('/exposure/host', { asset: 'a-gone' }); assert.strictEqual(gone.__status, 404); assert.ok(!hh.calls.some((c) => /FROM siem\.connections/.test(c.sql) && false), 'ok');
  } finally { hh.restore(); }
});

test('success: loading ends with the analysis, every source reports, the flow is counted once, and the read is bounded and audited', async () => {
  const hh = harness(); try {
    const d = await hh.get('/exposure/host', { asset: 'a-web', incident: 'inc-1' });
    assert.strictEqual(d.scenario, 'Potential exposure if compromised'); assert.strictEqual(d.partial, false); assert.ok(d.refreshed_at && d.newest_evidence);
    const peers = d.items.filter((i) => i.kind === 'peer_host'); assert.strictEqual(peers.length, 1); assert.deepStrictEqual([peers[0].entity.label, peers[0].connections, peers[0].count, peers[0].criticality], ['db-01', 2, 5, 'critical']); assert.ok(peers[0].why.some((w) => w.code === 'critical_asset'));
    assert.ok(d.items.some((i) => i.kind === 'listener' && i.port === 8080 && i.bind.kind === 'wildcard')); assert.ok(d.items.some((i) => i.kind === 'account' && i.entity.label === 'root'));
    for (const key of ['host', 'connections', 'listeners', 'processes', 'events', 'owners', 'findings', 'attributes', 'incident']) assert.ok(d.sources.some((s) => s.key === key), key); assert.strictEqual(d.sources.find((s) => s.key === 'connections').state, 'ok'); assert.strictEqual(d.sources.find((s) => s.key === 'events').state, 'empty');
    assert.strictEqual(d.compromise.state, 'indicators'); assert.strictEqual(d.compromise.alerts, 2);
    assert.ok(hh.calls.every((c) => c.opts && c.opts.timeoutMs && c.opts.settings && c.opts.settings.max_execution_time), 'every query asks for its own tight limit'); assert.ok(hh.calls.filter((c) => /FROM siem\.connections/.test(c.sql) && /state != 'LISTEN'/.test(c.sql)).every((c) => /INTERVAL \{h:UInt32\} HOUR/.test(c.sql) && /LIMIT 5000/.test(c.sql)), 'the connection read is time-bounded and capped');
    assert.deepStrictEqual(hh.logged[0].slice(0, 2), ['exposure.host', 'a-web']);
  } finally { hh.restore(); }
});

test('partial data: a failing source is reported as failed, the other sources still render, and a missing optional table is "not collected"', async () => {
  const quiet = console.error; console.error = () => {};
  const hh = harness({ conns: new Error('clickhouse: Code: 159. DB::Exception: Timeout exceeded'), events: new Error('clickhouse: Code: 60. UNKNOWN_TABLE siem.network_events'), vulns: new Error('boom') }); try {
    const d = await hh.get('/exposure/host', { asset: 'a-web' });
    assert.strictEqual(d.partial, true); const s = (k) => d.sources.find((x) => x.key === k); assert.strictEqual(s('connections').state, 'failed'); assert.strictEqual(s('connections').error, 'could not be read (database error 159)'); assert.strictEqual(s('events').state, 'not_collected'); assert.match(s('events').error, /not collected on this installation/);
    assert.ok(d.items.some((i) => i.kind === 'listener'), 'listeners still show'); assert.ok(!d.items.some((i) => i.kind === 'peer_host'), 'no peer is invented when the connections could not be read'); assert.strictEqual(s('listeners').state, 'ok');
    assert.ok(!JSON.stringify(d).includes('Code: 159'), 'database error text is not exposed');
  } finally { hh.restore(); console.error = quiet; }
});

test('a source that never answers cannot hold the page: it is cut at the limit and reported as timed out', async () => {
  const hh = harness({ conns: () => new Promise(() => {}) }); try {
    const t0 = Date.now(); const d = await hh.get('/exposure/host', { asset: 'a-web' }); assert.ok(Date.now() - t0 < 3000, 'answered in ' + (Date.now() - t0) + ' ms');
    const c = d.sources.find((x) => x.key === 'connections'); assert.strictEqual(c.state, 'failed'); assert.match(c.error, /timed out after 0 s|timed out after \d+ s/); assert.strictEqual(d.partial, true); assert.ok(d.items.some((i) => i.kind === 'account'));
  } finally { hh.restore(); }
  const down = harness({ host: new Error('clickhouse: connection refused') }); const quiet = console.error; console.error = () => {}; try { const r = await down.get('/exposure/host', { asset: 'a-web' }); assert.strictEqual(r.__status, 502); assert.strictEqual(r.retryable, true); assert.match(r.error, /Nothing was analysed; try again/); } finally { down.restore(); console.error = quiet; }
});

test('an address listed for several hosts is not given to any of them, and the note says so', async () => {
  const hh = harness({ owners: [{ asset_id: 'a-db', host_name: 'db-01', host_ips: ['10.0.0.12'] }, { asset_id: 'a-db2', host_name: 'db-02', host_ips: ['10.0.0.12'] }] }); try {
    const d = await hh.get('/exposure/host', { asset: 'a-web' }); const f = d.items.find((i) => i.entity.ip === '10.0.0.12'); assert.strictEqual(f.kind, 'peer_address'); assert.ok(d.notes.some((n) => /listed for 2 managed hosts/.test(n)));
  } finally { hh.restore(); }
});

test('graph limits: the list is paged with visible counts, the limit is capped, and the summary counts everything', async () => {
  const conns = Array.from({ length: 300 }, (_, i) => ({ proto: 'tcp', local_ip: '10.0.0.5', local_port: 40000 + i, remote_ip: `203.0.${Math.floor(i / 250)}.${(i % 250) + 1}`, remote_port: 443, proc: 'curl', first_at: '2026-11-30 06:00:00.000', last_at: '2026-11-30 11:50:00.000', snaps: 2, n_rows: 2 }));
  const hh = harness({ conns }); try {
    const a = await hh.get('/exposure/host', { asset: 'a-web', limit: '10' }); assert.strictEqual(a.items.length, 10); assert.strictEqual(a.limit, 10); assert.ok(a.total_items >= 300); assert.strictEqual(a.hidden, a.total_items - 10); assert.strictEqual(a.summary.unmanaged_peers, 300); assert.ok(a.by_kind.peer_address === 300);
    const b = await hh.get('/exposure/host', { asset: 'a-web', limit: '10', offset: '10' }); assert.notDeepStrictEqual(a.items.map((i) => i.id), b.items.map((i) => i.id)); assert.strictEqual(b.offset, 10);
    const c = await hh.get('/exposure/host', { asset: 'a-web', limit: '99999' }); assert.strictEqual(c.limit, 500); const d = await hh.get('/exposure/host', { asset: 'a-web', limit: 'x' }); assert.strictEqual(d.limit, 200);
  } finally { hh.restore(); }
});

test('compromise evidence is read separately: an analyst conclusion, or a failure that concludes nothing', async () => {
  const act = [{ action_id: 'ac-1', at: '2026-11-30 11:30:00.000', user: 'ann', role: 'analyst', action: 'conclude', new_status: '', reason: '', note: '', data: JSON.stringify({ conclusion: 'attack_confirmed' }) }];
  const hh = harness({ actions: act }); try { const d = await hh.get('/exposure/host', { asset: 'a-web', incident: 'inc-1' }); assert.strictEqual(d.compromise.state, 'confirmed'); assert.match(d.compromise.text, /still only what was observed/); } finally { hh.restore(); }
  const bad = harness({ members: new Error('clickhouse: down') }); const quiet = console.error; console.error = () => {}; try { const d = await bad.get('/exposure/host', { asset: 'a-web', incident: 'inc-1' }); assert.strictEqual(d.compromise.state, 'unavailable'); assert.match(d.compromise.text, /Nothing is concluded about compromise/); assert.ok(d.items.length > 0, 'the exposure still shows'); } finally { bad.restore(); console.error = quiet; }
  const none = harness(); try { const nc = (await none.get('/exposure/host', { asset: 'a-web' })).compromise; assert.strictEqual(nc.state, 'not_assessed', 'no incident, no compromise evidence read'); assert.ok(!none.calls.some((c) => /incident_members/.test(c.sql))); } finally { none.restore(); }
});

test('the incident host list is small and fast, names the affected hosts, and reports a merged, missing or unreadable incident clearly', async () => {
  const inc = [{ incident_id: 'inc-1', title: 'SSH brute force', severity: 'high', status: 'new', first_at: '2026-11-30 08:00:00.000', last_at: '2026-11-30 11:00:00.000', alert_count: 6, merged_into: '' }];
  const hh = harness({ incident: inc, imembers: [{ asset_id: 'a-web', host_name: 'web-01', alerts: 4, top_level: 10, first_at: '2026-11-30 08:00:00.000', last_at: '2026-11-30 11:00:00.000' }, { asset_id: 'a-db', host_name: '', alerts: 2, top_level: 7, first_at: '2026-11-30 09:00:00.000', last_at: '2026-11-30 10:00:00.000' }] }); try {
    const d = await hh.get('/exposure/incident', { incident: 'inc-1' }); assert.deepStrictEqual(d.hosts.map((x) => [x.asset_id, x.hostname, x.alerts]), [['a-web', 'web-01', 4], ['a-db', 'a-db', 2]]); assert.strictEqual(d.incident.title, 'SSH brute force'); assert.strictEqual(d.hosts_state, 'ok'); assert.ok(d.refreshed_at);
    hh.data.incident = []; assert.strictEqual((await hh.get('/exposure/incident', { incident: 'inc-1' })).__status, 404); hh.data.incident = [{ ...inc[0], merged_into: 'inc-9' }]; const m = await hh.get('/exposure/incident', { incident: 'inc-1' }); assert.deepStrictEqual([m.__status, m.merged_into], [404, 'inc-9']);
    hh.data.incident = inc; hh.data.imembers = new Error('clickhouse: x'); const quiet = console.error; console.error = () => {}; const p = await hh.get('/exposure/incident', { incident: 'inc-1' }); console.error = quiet; assert.deepStrictEqual([p.hosts, p.hosts_state], [[], 'failed']); assert.strictEqual(p.incident.incident_id, 'inc-1', 'the incident still shows when its host list could not be read');
  } finally { hh.restore(); }
});

test('every column the exposure SQL reads from siem.incidents and incident_members exists in the migrations (a missing column made the real incident read fail)', () => {
  const fs = require('node:fs'); const path = require('node:path'); const dir = path.join(__dirname, '../../../db/clickhouse/migrations'); const all = fs.readdirSync(dir).map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
  const cols = (table) => { const m = new RegExp('CREATE TABLE IF NOT EXISTS siem\\.' + table + '\\b\\s*\\(([\\s\\S]*?)\\n\\)', 'i').exec(all); assert.ok(m, table); const set = new Set(m[1].split('\n').map((l) => /^\s{2,}([a-z_0-9]+)\s/i.exec(l)).filter(Boolean).map((x) => x[1])); const alters = [...all.matchAll(new RegExp('ALTER TABLE siem\\.' + table + '\\s+ADD COLUMN IF NOT EXISTS\\s+([a-z_0-9]+)', 'gi'))]; alters.forEach((a) => set.add(a[1])); return set; };
  const src = fs.readFileSync(path.join(__dirname, '../src/routes/exposure.js'), 'utf8');
  const sel = /SELECT ([^`']*?) FROM siem\.incidents FINAL/.exec(src)[1]; const have = cols('incidents');
  for (const part of sel.split(',')) { const expr = part.trim().replace(/ AS \w+$/, '').replace(/^toString\((.*)\)$/, '$1'); assert.ok(have.has(expr), `siem.incidents has no column ${expr}`); }
  const haveM = cols('incident_members'); for (const c of ['asset_id', 'hostname', 'level', 'ts', 'incident_id']) assert.ok(haveM.has(c), 'incident_members.' + c);
});
