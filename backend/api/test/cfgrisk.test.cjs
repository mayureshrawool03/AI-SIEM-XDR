'use strict';
// Server Configuration Risk: scoring, missing and stale evidence, duplicates, documentation links, authorization, AI evidence. Pure functions plus the route table: no database.
const test = require('node:test');
const assert = require('node:assert');
const model = require('../src/cfgrisk/model');
const routes = require('../src/routes/cfgrisk');
const auth = require('../src/auth');
const SRC = require('../src/configcheck/sources.json');

const NOW = Date.parse('2026-11-30T12:00:00Z');
const at = (h) => new Date(NOW - h * 3600000).toISOString();
const host = (id, os = 'Ubuntu') => ({ asset_id: id, hostname: id + '.lan', os_name: os, os_version: '22.04', synthetic: 0 });
const cfg = (o = {}) => ({ id: 'CFG-' + 'a'.repeat(20), scope: 'server', state: 'failing', state_text: 'Failing', asset_id: 'h1', check_id: 'LNX-SSH-001', title: 'SSH allows empty passwords', severity: 'critical', observed: 'yes', expected: 'no', setting: 'sshd.permitemptypasswords',
  last_failed: at(1), last_observed: at(1), first_seen: at(30), os: { verified: true, name: 'Ubuntu' }, ...o });
const listener = (o = {}) => ({ asset_id: 'h1', port: 3306, proto: 'tcp', ip: '0.0.0.0', binds: ['0.0.0.0'], processes: ['mysqld'], ts: at(0.2), exposure: 'any', verdict: 'review', service: 'MySQL/MariaDB', why: 'Database exposed beyond the app tier.', recommendation: 'Bind to a private interface.', policy: { rule: 'Built-in reference' }, ...o });
const vuln = (o = {}) => ({ finding_id: 'F1', asset_id: 'h1', cve_id: 'CVE-2024-0001', severity: 'high', cvss: 7.5, package: 'openssl', installed: '3.0.1', fixed_version: '3.0.9', exploit_known: 0, scope: 'host', last_seen: at(2).replace('T', ' ').slice(0, 23), manual_status: 'open', ...o });
const agent = (o = {}) => ({ asset_id: 'h1', has_tls: 1, tls_enabled: 1, has_collectors: 1, collectors: ['logs'], reported_at: at(0.1).replace('T', ' ').slice(0, 23), ...o });
const ctx = (o = {}) => ({ hosts: [host('h1')], attrs: new Map(), configFindings: [], configAt: new Map([['h1', at(1)]]), configReadable: true, portRows: [], portAt: new Map([['h1', at(0.2)]]), portsReadable: true,
  vulnRows: [], softwareAt: new Map([['h1', at(2)]]), vulnReadable: true, agents: new Map([['h1', agent()]]), agentsReadable: true, ...o });
const one = (c) => model.assemble(c, NOW);

test('the score is the sum of finding points, capped at 100, and every factor is shown', () => {
  const a = one(ctx({ configFindings: [cfg()] }));      // critical 40 x confirmed 1.0 x none 1.0
  const h = a.hosts[0];
  assert.strictEqual(h.score, 40); assert.strictEqual(h.level, 'high'); assert.strictEqual(h.contributions.length, 1);
  assert.deepStrictEqual(h.contributions[0].parts, { severity: 'critical', severity_points: 40, confidence_factor: 1, confidence_basis: model.METHOD.confidence_why.misconfiguration, exploitability: 'none', exploitability_factor: 1, exploitability_basis: model.METHOD.exploitability_why.none });
  const many = one(ctx({ configFindings: ['LNX-SSH-001', 'LNX-PERM-001', 'WIN-CFG-001', 'WIN-CFG-002'].map((c) => cfg({ check_id: c, asset_id: 'h1' })) }));
  assert.strictEqual(many.hosts[0].score, 100, 'capped');
  assert.match(model.METHOD.formula, /min\(100/);
});

test('policy deviations and vulnerabilities are discounted; a known exploit raises, a listening package raises less', () => {
  const p = one(ctx({ portRows: [listener()] })).hosts[0];            // medium 12 x 0.6
  assert.strictEqual(p.contributions[0].points, 7.2); assert.strictEqual(p.score, 7);
  const v = one(ctx({ vulnRows: [vuln({ exploit_known: 1 })] })).hosts[0];     // high 25 x 0.8 x 1.3
  assert.strictEqual(v.contributions[0].points, 26);
  const l = one(ctx({ vulnRows: [vuln({ package: 'mysqld' })], portRows: [listener()] })).hosts[0];
  assert.ok(l.contributions.some((c) => c.parts.exploitability === 'listening' && c.points === 23), 'a process named like the package is listening: x1.15');
});

test('criticality scales the score only when an administrator set it; an unset host is never assumed to be critical', () => {
  const f = [cfg({ severity: 'high', check_id: 'LNX-SSH-002' })];
  const unset = one(ctx({ configFindings: f })).hosts[0];
  const crit = one(ctx({ configFindings: f, attrs: new Map([['h1', { criticality: 'critical', environment: 'production' }]]) })).hosts[0];
  assert.strictEqual(unset.score, 25); assert.strictEqual(unset.criticality_factor, 1);
  assert.strictEqual(crit.score, 33); assert.strictEqual(crit.base_score, 25); assert.strictEqual(crit.environment, 'production');
});

test('missing telemetry is not a vulnerable configuration: stale, unevaluated and silent sources add nothing and are listed apart', () => {
  const a = one(ctx({ configFindings: [cfg({ state: 'stale', state_text: 'old' }), cfg({ state: 'not_evaluated', check_id: 'LNX-SSH-002', state_text: 'could not evaluate' })] }));
  assert.strictEqual(a.hosts[0].score, 0); assert.strictEqual(a.findings.length, 0);
  assert.deepStrictEqual(a.not_run.map((x) => x.status).sort(), ['not_evaluated', 'stale']);
  assert.ok(a.not_run.every((x) => x.confidence.level === 'none' && x.kind === 'telemetry'));
  const silent = one(ctx({ configAt: new Map(), portAt: new Map(), softwareAt: new Map(), agents: new Map() })).hosts[0];
  assert.strictEqual(silent.score, null); assert.strictEqual(silent.level, 'unknown'); assert.match(silent.note, /not a clean result/);
});

test('a silent agent makes the rest of its report non-current, and a stale software inventory discounts vulnerabilities to zero', () => {
  const a = one(ctx({ agents: new Map([['h1', agent({ reported_at: at(30).replace('T', ' ').slice(0, 23), tls_enabled: 0 })]]), softwareAt: new Map([['h1', at(100)]]), vulnRows: [vuln()] }));
  assert.strictEqual(a.findings.length, 0, 'neither the old TLS flag nor the old inventory is current');
  assert.ok(a.not_run.some((x) => x.check_id === 'AGT-SILENT') && a.not_run.some((x) => x.check_id === 'VULN-PACKAGE' && x.status === 'stale'));
  assert.strictEqual(a.hosts[0].coverage.sources.find((s) => s.id === 'agent').state, 'stale');
  assert.strictEqual(a.hosts[0].coverage.confidence, 'partial', 'two of four sources are current: the score is a lower bound');
  assert.ok(a.hosts[0].coverage.percent < 100);
});

test('coverage is its own number: an unsupported OS is not held against the host, an unreadable source is "unavailable"', () => {
  const mac = one(ctx({ hosts: [host('h1', 'macOS')], configAt: new Map() })).hosts[0];
  assert.strictEqual(mac.coverage.sources.find((s) => s.id === 'config').state, 'unsupported'); assert.strictEqual(mac.coverage.applicable, 3);
  const un = one(ctx({ portsReadable: false, portRows: [] })).hosts[0];
  assert.strictEqual(un.coverage.sources.find((s) => s.id === 'ports').state, 'unavailable'); assert.ok(un.coverage.percent < 100);
});

test('one underlying issue counts once: the CVEs of a package, a repeated record, and the same port on both address families', () => {
  const a = one(ctx({ vulnRows: [vuln(), vuln({ finding_id: 'F2', cve_id: 'CVE-2024-0002', severity: 'critical', exploit_known: 1 }), vuln({ finding_id: 'F3', cve_id: 'CVE-2024-0003' })] }));
  assert.strictEqual(a.findings.length, 1); assert.deepStrictEqual(a.findings[0].cves, ['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003']); assert.strictEqual(a.findings[0].severity, 'critical'); assert.strictEqual(a.findings[0].exploit_known, true);
  const dup = model.dedupe([{ ...model.fromPorts({ asset_id: 'h1', hostname: 'h1' }, [listener()], 'linux').findings[0], evidence_source: 'A' }, { ...model.fromPorts({ asset_id: 'h1', hostname: 'h1' }, [listener({ proto: 'tcp6' })], 'linux').findings[0], evidence_source: 'B' }]);
  assert.strictEqual(dup.length, 1); assert.strictEqual(dup[0].also_reported_by.length, 1);
  const twice = one(ctx({ configFindings: [cfg(), cfg()] })); assert.strictEqual(twice.findings.length, 1); assert.strictEqual(twice.hosts[0].score, 40);
});

test('the same input always gives the same scores and ids, in any input order', () => {
  const c = ctx({ configFindings: [cfg(), cfg({ check_id: 'LNX-SSH-002', severity: 'high' })], portRows: [listener(), listener({ port: 6379, verdict: 'risky', service: 'Redis' })], vulnRows: [vuln()] });
  const a = one(c); const b = one({ ...c, configFindings: [...c.configFindings].reverse(), portRows: [...c.portRows].reverse() });
  assert.deepStrictEqual(a.hosts.map((x) => [x.asset_id, x.score, x.level]), b.hosts.map((x) => [x.asset_id, x.score, x.level]));
  assert.deepStrictEqual(a.findings.map((x) => x.id), b.findings.map((x) => x.id));
  assert.deepStrictEqual(JSON.stringify(a), JSON.stringify(one(c)));
});

test('only a listener beyond loopback that the policy rates risky or sensitive is a finding; "unknown" is the policy having no opinion', () => {
  const rows = [listener({ exposure: 'localhost', verdict: 'local' }), listener({ port: 8888, verdict: 'unknown' }), listener({ port: 80, verdict: 'expected' }), listener({ port: 23, verdict: 'risky', service: 'Telnet' })];
  const f = one(ctx({ portRows: rows })).findings;
  assert.deepStrictEqual(f.map((x) => x.port), [23]); assert.strictEqual(f[0].kind, 'policy_deviation'); assert.strictEqual(f[0].severity, 'high');
  assert.ok(f[0].confidence.limitations.some((x) => /firewalls and NAT/.test(x)));
});

test('the four kinds stay distinct', () => {
  const a = one(ctx({ configFindings: [cfg(), cfg({ state: 'stale', check_id: 'LNX-SSH-002' })], portRows: [listener()], vulnRows: [vuln()], agents: new Map([['h1', agent({ tls_enabled: 0 })]]) }));
  assert.deepStrictEqual([...new Set(a.findings.map((x) => x.kind))].sort(), ['misconfiguration', 'policy_deviation', 'vulnerability']);
  assert.ok(a.not_run.every((x) => x.kind === 'telemetry'));
  assert.ok(Object.keys(model.KINDS).length === 4);
});

test('official documentation: only registered sources, chosen for the host OS, each with a reason; an unregistered port gets none', () => {
  const lin = one(ctx({ configFindings: [cfg()] })); const f = lin.findings[0]; const docs = model.docsFor(f, 'linux');
  assert.ok(docs.length >= 1); for (const d of docs) { assert.ok(Object.values(SRC.sources).some((s) => s.url === d.url), 'URL comes from sources.json'); assert.match(d.reason, /Linux/); assert.ok(d.version_note && d.checked); }
  assert.strictEqual(docs[0].publisher, 'OpenBSD');
  const win = one(ctx({ hosts: [host('h1', 'Windows Server 2022')], portRows: [listener({ port: 3389, verdict: 'risky', service: 'RDP' }), listener({ port: 22, verdict: 'review', service: 'SSH' }), listener({ port: 31337, verdict: 'risky' })] }));
  const by = Object.fromEntries(win.findings.map((x) => [x.port, model.docsFor(x, 'windows')]));
  assert.strictEqual(by[3389][0].publisher, 'Microsoft Learn'); assert.deepStrictEqual(by[22], [], 'the SSH page does not apply to a Windows host'); assert.deepStrictEqual(by[31337], []);
  assert.ok(model.unknownOf(win.findings.find((x) => x.port === 31337), []).some((x) => /No official source/.test(x)));
  for (const k of Object.values(model.PORT_DOCS)) assert.ok(SRC.sources[k[0]], 'every port doc key exists in the registry');
  assert.ok(!JSON.stringify(docs).includes('example.com'));
});

test('AI evidence: facts are the finding\'s own, secrets are masked, nothing about other hosts goes in', () => {
  const f = one(ctx({ configFindings: [cfg({ observed: 'password=hunter2secret token=abcd1234efgh' })] })).findings[0];
  const facts = model.factsOf(f, 'Ubuntu 22.04', model.docsFor(f, 'linux'));
  const text = JSON.stringify(facts);
  assert.ok(!/hunter2secret|abcd1234efgh/.test(text), 'secret-looking values are masked'); assert.ok(facts.every((x, i) => x.ref === 'E' + (i + 1)));
  assert.ok(facts.some((x) => x.label === 'Official source') && !/h2\.lan/.test(text));
});

test('advice is deterministic text with impact and verification; a reversible fix only where a playbook exists; the advice never claims it was applied', () => {
  const f = one(ctx({ configFindings: [cfg()] })).findings[0]; const adv = model.adviceFor(f, 'linux');
  assert.ok(adv.fix && adv.impact && adv.verify && adv.preconditions); assert.strictEqual(adv.reversible, true); assert.match(adv.note, /changes nothing/);
  assert.match(adv.verify, /LATER configuration scan/);
  const port = one(ctx({ portRows: [listener()] })).findings[0]; assert.strictEqual(model.adviceFor(port, 'linux').reversible, null);
});

test('routes: every read needs `read`, the AI draft needs `ai`, and a viewer cannot ask for one', () => {
  const seen = []; const app = { get: (p, ...a) => seen.push(['GET', p, a[0] && a[0].perm]), post: (p, ...a) => seen.push(['POST', p, a[0] && a[0].perm]) };
  routes(app, (perm, fn) => [{ perm }, fn]);
  const m = Object.fromEntries(seen.map(([v, p, perm]) => [v + ' ' + p, perm]));
  assert.deepStrictEqual(m, { 'GET /config-risk': 'read', 'GET /config-risk/host': 'read', 'GET /config-risk/finding': 'read', 'POST /config-risk/finding/ai': 'ai', 'POST /config-risk/finding/sources': 'triage', 'POST /config-risk/finding/ai-cancel': 'ai', 'GET /config-risk/finding/ai-job': 'read' });
  assert.ok(auth.can('viewer', 'read')); assert.ok(!auth.can('viewer', 'ai'), 'a viewer cannot start the AI draft');
});

test('filters: severity, category, host, environment, status, kind and text; checks that could not run only appear for a non-open status', () => {
  const c = ctx({ hosts: [host('h1'), host('h2')], attrs: new Map([['h2', { environment: 'staging' }]]), configFindings: [cfg(), cfg({ asset_id: 'h2', check_id: 'LNX-SSH-002', severity: 'high' }), cfg({ state: 'stale', check_id: 'LNX-PERM-001', asset_id: 'h1' })],
    configAt: new Map([['h1', at(1)], ['h2', at(1)]]), portAt: new Map([['h1', at(1)], ['h2', at(1)]]), softwareAt: new Map([['h1', at(1)], ['h2', at(1)]]), agents: new Map([['h1', agent()], ['h2', agent({ asset_id: 'h2' })]]) });
  const a = one(c); const f = (q) => routes.filter(a, q);
  assert.strictEqual(f({}).findings.length, 2); assert.strictEqual(f({ severity: 'critical' }).findings.length, 1); assert.strictEqual(f({ environment: 'staging' }).findings[0].asset_id, 'h2');
  assert.strictEqual(f({ category: 'authentication' }).findings.length, 2); assert.strictEqual(f({ host: 'h1' }).hosts.length, 1); assert.strictEqual(f({ q: 'lnx-ssh-002' }).findings.length, 1);
  assert.strictEqual(f({ status: 'stale' }).findings.length, 0); assert.ok(f({ status: 'stale' }).not_run.some((x) => x.check_id === 'LNX-PERM-001'));
  assert.strictEqual(f({ severity: 'bogus' }).findings.length, 2, 'an unknown filter value is ignored, never injected');
  assert.strictEqual(f({ level: 'high' }).hosts.every((x) => x.level === 'high'), true);
});

test('the method is labelled an assessment, not a guarantee, and states what is not counted and what is not collected', () => {
  const a = one(ctx());
  assert.match(a.method.statement, /not a guarantee/); assert.match(a.method.not_counted, /contributes 0/);
  assert.ok(a.not_collected.length >= 6 && a.not_collected.some((x) => /Password policy/.test(x.name)));
  assert.ok(a.fleet.categories.every((c) => model.CATEGORIES[c.id]));
});

test('AI recommendation failure: an unreachable or disabled AI service gives a plain failed state, and the score, findings and advice are unchanged', async () => {
  const G = require('../src/guidance'); const store = require('../src/recommend/store'); const audit = require('../src/audit'); audit.log = () => {};
  const c = ctx({ configFindings: [cfg()] }); const before = JSON.stringify(one(c));
  const f = one(c).findings[0]; const docs = model.docsFor(f, 'linux'); const ev = G.evidenceOf('subject', model.factsOf(f, 'Ubuntu', docs), model.unknownOf(f, docs));
  const req = { user: { name: 't', role: 'analyst' }, ip: '127.0.0.1', headers: {}, query: {}, body: { auto: true } };
  const env = { u: process.env.AI_GATEWAY_URL, e: process.env.AI_ENABLED }; const hist = store.history; const add = store.add;
  store.history = async () => { const e = new Error('Code: 60 UNKNOWN_TABLE'); throw e; }; store.add = async () => { const e = new Error(store.MSG); e.unavailable = true; throw e; };
  Object.defineProperty(G.POLICY, 'attemptMs', { value: 400, configurable: true }); G.POLICY.backoffMs = [1, 1];
  try {
    process.env.AI_GATEWAY_URL = 'http://127.0.0.1:9'; process.env.AI_ENABLED = 'true';
    const down = await G.start(req, 'cfgrisk:' + f.id, 'configuration', ev, ['h1.lan']);
    assert.strictEqual(down.status, 'running');
    for (let i = 0; i < 300 && G._inflight.size; i++) await new Promise((r) => setTimeout(r, 20));
    const v = await G.view('cfgrisk:' + f.id, ev, req);
    assert.strictEqual(v.ai_job.state, 'failed'); assert.strictEqual(v.ai_job.kind, 'unreachable'); assert.match(v.ai_job.error, /unaffected/); assert.strictEqual(v.ai_job.ai_state, 'unavailable');
    process.env.AI_ENABLED = 'false';
    assert.strictEqual((await G.start(req, 'cfgrisk:' + f.id, 'configuration', ev, ['h1.lan'])).kind, 'disabled');
  } finally { store.history = hist; store.add = add; for (const [k, v] of [['AI_GATEWAY_URL', env.u], ['AI_ENABLED', env.e]]) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } G._mem.clear(); }
  assert.strictEqual(JSON.stringify(one(c)), before, 'nothing the AI does can reach the score');
});

test('the uncertainty the AI is given is explicit: limitations and "no official source" travel with the evidence', () => {
  const G = require('../src/guidance');
  const f = one(ctx({ portRows: [listener({ port: 31337, verdict: 'risky', service: 'x' })] })).findings[0];
  const ev = G.evidenceOf('s', model.factsOf(f, 'Ubuntu', []), model.unknownOf(f, []));
  const doc = JSON.parse(ev.text);
  assert.ok(doc.not_known.some((x) => /No official source/.test(x))); assert.ok(doc.not_known.some((x) => /Reachability is not known/.test(x)));
});

test('the host query never aliases an aggregate to a column its WHERE uses (ClickHouse Code 184: aggregate found in WHERE)', async () => {
  const ch = require('../src/ch'); const C = require('../src/cfgrisk/collect'); const seen = []; const orig = ch.query;
  ch.query = async (sql) => { seen.push(sql); throw new Error('stop after the first query'); };
  try { for (const demo of ['', 'hide', 'only']) await C.read({ demo }, NOW).catch(() => {}); } finally { ch.query = orig; }
  assert.strictEqual(seen.length, 3);
  for (const sql of seen) { const where = /WHERE([\s\S]*?)GROUP BY/.exec(sql)[1]; for (const [, alias] of sql.matchAll(/\b(?:max|min|any|anyLast|anyLastIf|argMax|count|sum)\w*\([^)]*\)\s+AS\s+(\w+)/g)) assert.ok(!new RegExp('\\b' + alias + '\\b').test(where), `alias "${alias}" is also used in the WHERE`); }
});
