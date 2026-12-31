'use strict';
// MITRE ATT&CK mapping and coverage, guided remediation, integrity states, and the model check
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const A = require('../src/attack/model');
const R = require('../src/remediation/model');
const F = require('../src/fim/model');
const G = require('../src/guidance');

const BACKEND = path.join(__dirname, '..', '..');
A.useMap(JSON.parse(fs.readFileSync(path.join(BACKEND, 'ruleset', 'mitre_map.json'), 'utf8')));

test('the platform detection catalog matches the techniques in the detection code', () => {
  const native = fs.readFileSync(path.join(BACKEND, 'services', 'processor', 'native.py'), 'utf8');
  const code = [...new Set([...native.matchAll(/"(T\d{4}(?:\.\d{3})?)"/g)].map((m) => m[1]))].sort();
  assert.deepStrictEqual([...new Set(A.CATALOG.native.flatMap((d) => d.mitre))].sort(), code, 'run the generator described in docs/mitre-attack.md');
  const ids = new Set([...native.matchAll(/"(sx-[a-z0-9]+-\d+)"/g)].map((m) => m[1])); for (const m of native.matchAll(/_win\("(\d+)"/g)) ids.add('sx-win-' + m[1]);
  for (const d of A.CATALOG.native) assert.ok(ids.has(d.id), d.id);
  const ueba = fs.readFileSync(path.join(BACKEND, 'services', 'ai', 'ueba.py'), 'utf8').match(/^MITRE = (\{.*\})$/m)[1];
  assert.deepStrictEqual(Object.fromEntries(A.CATALOG.ueba.map((d) => [d.id.slice(5), d.mitre])), JSON.parse(ueba));
});

test('the ATT&CK version is never guessed; sub-techniques and unknown ids are described honestly', () => {
  assert.strictEqual(A.version({}).version, ''); assert.match(A.version({}).note, /not recorded/); assert.strictEqual(A.version({ ATTACK_VERSION: 'v19' }).version, 'v19'); assert.strictEqual(A.version({ ATTACK_VERSION: 'latest' }).version, '');
  const s = A.describe('T1003.001'); assert.deepStrictEqual([s.sub, s.parent, s.parent_name, s.known], [true, 'T1003', 'OS Credential Dumping', true]);
  const u = A.describe('T9999'); assert.deepStrictEqual([u.known, u.name, u.tactics], [false, '', []]);
});

test('mapping labels follow the source; response activity is not observed behaviour; false positives do not count', () => {
  assert.deepStrictEqual(['sx-ctr-101', 'wazuh-5712', 'ai-x'].map((r) => { const m = A.mappingOf('alerts', r); return `${m.relation}/${m.confidence}`; }), ['direct/high', 'direct/medium', 'inferred/low']);
  for (const s of ['incidents', 'ueba', 'response']) assert.strictEqual(A.mappingOf(s).relation, 'inferred');
  const item = (o) => ({ source: 'alerts', relation: 'direct', confidence: 'high', severity: 'high', status: 'open', open: true, count: 1, hosts: [{ id: 'a', name: 'a' }], last_ts: 'x', ...o });
  assert.strictEqual(A.summarise('T1110', [item({ source: 'response', relation: 'inferred', severity: '' })]).observed, false);
  const fp = A.summarise('T1110', [item({ status: 'false_positive', open: false })]); assert.deepStrictEqual([fp.observed, fp.relation, fp.hosts.length], [false, 'unmapped', 0]);
});

test('coverage separates observed, ready, unconfirmed, missing telemetry, unknown and no detection', () => {
  const t = (state) => ({ state }); const d = (telemetry) => [{ telemetry }];
  assert.strictEqual(A.coverageState(true, [], {}), 'observed'); assert.strictEqual(A.coverageState(false, [], {}), 'not_covered');
  assert.strictEqual(A.coverageState(false, d(['k8s_audit']), { k8s_audit: t('receiving') }), 'ready'); assert.strictEqual(A.coverageState(false, d(['k8s_audit']), { k8s_audit: t('none') }), 'no_telemetry');
  assert.strictEqual(A.coverageState(false, d(['generic_logs']), { host_logs: t('receiving') }), 'unconfirmed'); assert.strictEqual(A.coverageState(false, d(['generic_logs']), { host_logs: t('none') }), 'no_telemetry');
  assert.strictEqual(A.coverageState(false, d(['web_logs']), { web_logs: t('unavailable') }), 'unknown');
  assert.deepStrictEqual(Object.keys(A.COVERAGE), ['observed', 'ready', 'unconfirmed', 'no_telemetry', 'unknown', 'not_covered']);
  for (const [, help] of Object.values(A.COVERAGE)) assert.doesNotMatch(help, /cannot occur|is safe|protected/i);
  const by = A.detectionsByTechnique([{ id: '1', level: 10, mitre: ['T1190'], groups: ['web'], description: 'x' }, { id: '2', level: 2, mitre: ['T1190'], groups: [], description: 'below the alert level' }, { id: '3', level: 10, noalert: true, mitre: ['T1190'], groups: [] }]);
  assert.deepStrictEqual(by.get('T1190').map((x) => x.id), ['sx-k8s-101', 'wazuh-1']);
});

const finding = (o = {}) => ({ finding_id: 'f1', cve_id: 'CVE-2026-1', severity: 'high', cvss: 0, package: 'openssl', installed: '3.0.1-1', fixed_version: '3.0.1-4', asset_id: 'a', hostname: 'web', scope: 'host', image: '', exploit_known: 0, status: 'open', first_seen: '2026-11-20 00:00:00', last_seen: '2026-11-26 00:00:00', refs: [], description: '', ...o });
const NOW = Date.parse('2026-11-26T01:00:00Z');
const make = (o = {}, f = {}) => R.plan({ finding: finding(f), asset: { hostname: 'web', os_name: 'Ubuntu', os_version: '22.04' }, inventory: { scan_ts: '2026-11-26T00:00:00.000Z', versions: ['3.0.1-1'], source: 'dpkg' }, listeners: { state: 'ok', rows: [] }, advisories: { state: 'ok', rows: [] }, now: NOW, ...o });
const items = (p) => p.steps.flatMap((s) => s.items);
const commands = (p) => items(p).filter((i) => i.command).map((i) => i.command);

test('remediation has the five steps in order and separates verified data from general guidance', () => {
  const p = make();
  assert.deepStrictEqual(p.steps.map((s) => s.id), ['validate', 'assess', 'patch', 'plan', 'verify']);
  assert.ok(items(p).every((i) => ['verified', 'general'].includes(i.basis))); assert.ok(p.facts.every((f) => f.source));
  assert.match(p.facts.find((f) => f.label === 'Severity in the feed').value, /no CVSS score recorded/);
  assert.match(p.exposure.text, /does not show that the component is unused/); assert.deepStrictEqual(p.alternatives, [], 'no mitigation without an authoritative source'); assert.match(p.mitigation_note, /none is suggested/);
  assert.ok(commands(p).includes('sudo apt-get update && sudo apt-get install --only-upgrade openssl'));
  assert.ok(items(p).filter((i) => i.command).every((i) => /not taken from the advisory/.test(i.command_note)));
});

test('a change command needs a verified operating system, a current inventory and a safe target version', () => {
  const change = (p) => commands(p).filter((c) => /install|upgrade/.test(c));
  assert.strictEqual(change(make()).length, 1); assert.ok(commands(make()).includes('sudo apt-get update && apt-cache policy openssl'), 'the offered version is checked first');
  const noOs = make({ asset: { hostname: 'web' } }); assert.deepStrictEqual(commands(noOs), []); assert.ok(noOs.unknown.some((u) => /operating system is not recorded/.test(u)));
  const wrong = make({ asset: { hostname: 'web', os_name: 'Rocky Linux' } }); assert.deepStrictEqual(commands(wrong), [], 'dpkg syntax is never shown for an RPM distribution');
  assert.deepStrictEqual(change(make({ inventory: { scan_ts: '2026-11-20T00:00:00.000Z', versions: ['3.0.1-1'], source: 'dpkg' } })), [], 'stale inventory');
  assert.deepStrictEqual(change(make({}, { fixed_version: '3.0.1-4; reboot' })), []);
  assert.strictEqual(R.osFits('rpm', 'SUSE Linux Enterprise Server'), false);
});

test('no patch version, command or citation is made up', () => {
  const none = make({}, { fixed_version: '' });
  assert.strictEqual(none.patch.state, 'not_listed'); assert.match(items(none).find((i) => /no fixed version/.test(i.text)).text, /Do not guess/); assert.ok(commands(none).every((c) => c.startsWith('dpkg-query')), 'only the read-only check');
  assert.deepStrictEqual(commands(make({ inventory: { scan_ts: '', versions: [], source: '' } })), [], 'unknown package manager: no command');
  assert.deepStrictEqual(commands(make({}, { package: 'openssl; rm -rf /' })), []); assert.deepStrictEqual(commands(make({}, { scope: 'image', image: 'nginx:1' })), []); assert.deepStrictEqual(commands(make({}, { package: 'windows-os' })), []);
  const pip = make({ inventory: { scan_ts: '2026-11-26T00:00:00.000Z', versions: ['1.0'], source: 'pip' } }, { package: 'requests', installed: '1.0', fixed_version: '' }); assert.ok(!commands(pip).some((c) => c.includes('install')));
  assert.deepStrictEqual(none.citations, []); assert.ok(none.unknown.some((u) => /No advisory link is stored/.test(u)));
  assert.ok(!JSON.stringify(none).includes('nvd.nist.gov'), 'no link is built from the CVE id');
});

test('citations are https references from stored data; only known publishers are called authoritative', () => {
  const c = R.citations(['https://blog.example.test/x', 'http://ubuntu.com/a', 'javascript:alert(1)', 'https://ubuntu.com/security/CVE-2026-1', 'https://ubuntu.com.evil.test/a', 'https://user:pw@debian.org/x', 'https://github.com/advisories/GHSA-aaaa', 'https://github.com/someone/repo']);
  assert.deepStrictEqual(c.filter((x) => x.authoritative).map((x) => x.url), ['https://ubuntu.com/security/CVE-2026-1', 'https://github.com/advisories/GHSA-aaaa']);
  assert.ok(c.every((x) => x.url.startsWith('https://')) && !c.some((x) => x.url.includes('user:pw')));
});

test('a stale, changed or missing inventory is flagged', () => {
  const inv = (o) => R.inventoryCheck(finding(), { scan_ts: '2026-11-26T00:00:00.000Z', versions: ['3.0.1-1'], ...o }, NOW).state;
  assert.strictEqual(inv({}), 'confirmed'); assert.strictEqual(inv({ versions: ['3.0.1-4'] }), 'changed'); assert.strictEqual(inv({ versions: [] }), 'gone'); assert.strictEqual(inv({ scan_ts: '2026-11-20T00:00:00.000Z' }), 'stale'); assert.strictEqual(inv({ scan_ts: '' }), 'none'); assert.strictEqual(inv({ unavailable: true }), 'unavailable');
  assert.strictEqual(make({ inventory: { scan_ts: '2026-11-26T00:00:00.000Z', versions: ['3.0.1-5'], source: 'dpkg' } }).patch.state, 'may_be_fixed');
});

const iso = (secondsAgo) => new Date(NOW - secondsAgo * 1000).toISOString();
const status = (fim, over = {}) => ({ has_collectors: 1, collectors: ['fim'], reported_ts: iso(30), stats: JSON.stringify(fim ? { fim: { last_scan_ts: Math.floor(NOW / 1000) - 60, interval_s: 300, files: 10, roots: [], ...fim } } : {}), ...over });
const state = (s, extra = {}) => F.monitorState({ heartbeat: iso(30), status: s, now: NOW, ...extra }).state;

test('integrity monitoring states: gaps, stale checks and unknowns are never shown as fine', () => {
  assert.strictEqual(state(status({})), 'reporting');
  assert.strictEqual(state(status({ truncated: true })), 'incomplete'); assert.strictEqual(state(status({ unreadable: 2 })), 'incomplete'); assert.strictEqual(state(status({ roots: [{ path: '/x', state: 'missing' }] })), 'incomplete');
  // one absent path among checked ones is named, but is not a gap; it must not hide a real one
  const roots = [{ path: '/etc', state: 'ok', files: 3 }, { path: '/usr/local/sbin', state: 'missing', files: 0 }];
  const partly = F.monitorState({ heartbeat: iso(30), status: status({ roots }), now: NOW });
  assert.strictEqual(partly.state, 'reporting'); assert.deepStrictEqual(partly.problems, []); assert.match(partly.notes.join(), /\/usr\/local\/sbin/);
  assert.strictEqual(state(status({ roots, unhashed: 1 })), 'incomplete'); assert.strictEqual(state(status({ roots: [...roots, { path: '/y', state: 'unreadable', files: 0 }] })), 'incomplete');
  assert.strictEqual(state(status({ last_scan_ts: Math.floor(NOW / 1000) - 3600 })), 'stale');
  assert.strictEqual(state(status(null)), 'not_reported'); assert.strictEqual(state(null), 'not_reported'); assert.strictEqual(state(status({}, { collectors: ['logs'] })), 'disabled');
  assert.strictEqual(F.monitorState({ heartbeat: iso(3600), status: status({}, { reported_ts: iso(3600) }), now: NOW }).state, 'agent_offline'); assert.strictEqual(F.monitorState({ heartbeat: '', status: null, now: NOW }).state, 'agent_offline');
  assert.strictEqual(state(status({}), { statusAvailable: false }), 'unavailable'); assert.strictEqual(state({ ...status({}), stats: 'not json' }), 'not_reported');
  for (const [label] of Object.values(F.STATES)) assert.doesNotMatch(label, /verified|intact|secure|clean|ok\b/i);
});

const row = (o) => ({ change_type: 'modified', path: '/etc/ssh/sshd_config', old_sha256: 'a', new_sha256: 'a', old_size: 1, new_size: 1, old_mode: '0600', new_mode: '0600', old_owner: 'root', new_owner: 'root', ...o });
test('a change is compared with its baseline; a missing baseline or hash is not a match', () => {
  const base = row({});
  assert.strictEqual(F.againstBaseline(row({}), base).state, 'matches'); assert.match(F.againstBaseline(row({}), base).text, /not proof/);
  assert.deepStrictEqual(F.againstBaseline(row({ new_mode: '0666' }), base).differences, ['permissions: expected 0600, observed 0666'], 'a permission-only change differs');
  assert.strictEqual(F.againstBaseline(row({ new_sha256: '' }), base).state, 'cannot_compare'); assert.strictEqual(F.againstBaseline(row({}), null).state, 'no_baseline'); assert.strictEqual(F.againstBaseline(row({ change_type: 'deleted' }), base).state, 'differs');
  assert.deepStrictEqual(F.observed(row({ new_sha256: 'b' })), ['The content changed (the SHA-256 differs).']);
  assert.strictEqual(F.reviewOf(undefined), 'unknown'); assert.strictEqual(F.reviewOf('anything'), 'unknown');
  const g = F.guidance(row({ attribution: 'owner_only' }), { state: 'no_baseline' }, []); assert.match(g.investigate.join(' '), /not recorded/); assert.match(g.recover.join(' '), /cannot restore|No baseline is stored/);
});

test('model check: each state is named, and the address and detail are for administrators only', async () => {
  const before = process.env.AI_ENABLED; delete process.env.AI_ENABLED;
  const reply = (status, body) => async () => ({ status, ok: status === 200, json: async () => body });
  const ask = (fetcher, role = 'viewer') => G.modelStatus({ user: { role } }, fetcher);
  try {
    for (const st of ['ready', 'offline', 'model_missing', 'request_failed', 'disabled']) assert.strictEqual((await ask(reply(200, { state: st, model: 'qwen2.5:3b' }))).state, st);
    assert.strictEqual((await ask(async () => { throw new Error('ECONNREFUSED ai:8090'); })).state, 'unreachable'); assert.strictEqual((await ask(reply(401, {}))).state, 'unauthorized'); assert.strictEqual((await ask(reply(404, {}))).state, 'old_service'); assert.strictEqual((await ask(reply(500, null))).state, 'request_failed');
    const body = { state: 'model_missing', model: 'qwen2.5:3b', url: 'http://ollama:11434', installed: ['llama3'], detail: 'x' };
    assert.doesNotMatch(JSON.stringify(await ask(reply(200, body))), /ollama:11434|llama3/); assert.strictEqual((await ask(reply(200, body), 'admin')).url, 'http://ollama:11434');
    process.env.AI_ENABLED = 'false'; assert.strictEqual((await ask(async () => { throw new Error('not called'); })).state, 'disabled');
  } finally { if (before === undefined) delete process.env.AI_ENABLED; else process.env.AI_ENABLED = before; }
});

test('evidence for the model is numbered, bounded and says when it was shortened', () => {
  const facts = Array.from({ length: 40 }, (_, i) => ({ ref: 'E' + (i + 1), label: 'L' + i, value: 'v'.repeat(300) }));
  const e = G.evidenceOf('s', facts, []); assert.ok(e.text.length <= G.MAX_CHARS); assert.match(JSON.parse(e.text).shortened, /not complete/); assert.deepStrictEqual(e.refs, e.lines.map((l) => l.ref));
});

test('routes: reviews and status changes need permission and confirmation', async () => {
  const routes = {}; const add = (m) => (p, ...f) => { routes[`${m} ${p}`] = f; }; const app = { get: add('GET'), post: add('POST') };
  for (const m of ['integrity', 'remediation', 'attack', 'intel']) require('../src/routes/' + m)(app, (perm, fn) => [perm, fn]);
  assert.deepStrictEqual(['POST /fim/change/:id/review', 'POST /fim/change/:id/ai', 'POST /remediation/:id/ai', 'POST /vuln/findings/:id/status', 'GET /fim/monitoring', 'GET /remediation/:id', 'GET /attack/coverage'].map((k) => routes[k][0]), ['triage', 'ai', 'ai', 'finding_status', 'read', 'read', 'read']);
  const call = (k, body) => routes[k][1]({ params: { id: 'fim-1' }, body, query: {}, user: { name: 'a', role: 'analyst' } }, {});
  assert.match((await call('POST /fim/change/:id/review', { status: 'approved', note: 'CHG-1' })).error, /not confirmed/); assert.match((await call('POST /fim/change/:id/review', { status: 'approved', confirm: true })).error, /what approved it/); assert.match((await call('POST /fim/change/:id/review', { status: 'reverted', confirm: true })).error, /approved, unexplained or unknown/);
  assert.match((await call('POST /vuln/findings/:id/status', { status: 'resolved' })).error, /not confirmed/);
});
