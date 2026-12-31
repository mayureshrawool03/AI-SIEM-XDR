'use strict';
// Configuration assessment (src/configcheck): platform separation, command safeguards, official sources, retrieval safety, verification from later scans, and the audit trail.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const P = require('../src/configcheck/playbooks');
const R = require('../src/configcheck/retrieve');
const F = require('../src/configcheck/findings');
const W = require('../src/configcheck/workflow');
const ch = require('../src/ch');
const audit = require('../src/audit');

const NOW = Date.parse('2026-11-26T12:00:00Z');
const finding = (o = {}) => ({ id: 'CFG-x', scope: 'container', platform: 'docker', check_id: 'CTR-001', state: 'failing', state_text: 'x', evidence: 'privileged=true', last_failed_text: 'today', expected: 'not privileged',
  resource: { kind: 'Container', name: 'api', namespace: '', cluster: '' }, os: { name: '', id: '', verified: false }, ...o });
const server = (check, os, o = {}) => finding({ scope: 'server', platform: check.startsWith('WIN') ? 'windows' : 'linux', check_id: check, resource: { kind: 'Host', name: 'web-01', namespace: '', cluster: '' }, os: { name: os, id: os.split(' ')[0].toLowerCase(), verified: true }, ...o });
const planOf = (f, described = { sources: [] }) => P.plan(f, P.playbook(f.platform, f.check_id), described);
const commands = (plan) => plan.flatMap((s) => s.items).filter((i) => i.command).map((i) => i.command);

test('every check the processor can raise has a playbook on its own platform, and none on any other', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'services', 'processor', 'native.py'), 'utf8') + fs.readFileSync(path.join(__dirname, '..', '..', 'services', 'processor', 'server_checks.py'), 'utf8');
  const ids = [...new Set([...src.matchAll(/"((?:CTR|K8S|K8S-RBAC|LNX-[A-Z]+|WIN-CFG)-\d{3})"/g)].map((m) => m[1]))];
  assert.ok(ids.length >= 34, String(ids.length));
  const platforms = ['docker', 'kubernetes', 'linux', 'windows'];
  for (const id of ids) assert.deepStrictEqual(platforms.filter((p) => P.playbook(p, id)), [id.startsWith('CTR') ? 'docker' : id.startsWith('K8S') ? 'kubernetes' : id.startsWith('LNX') ? 'linux' : 'windows'], id);
  assert.strictEqual(P.platformOf('server', undefined), '', 'a server with an unknown platform gets no playbook');
});

test('no plan contains another platform\'s commands', () => {
  const foreign = { docker: /kubectl|sysctl|Set-|Get-|apt-get|systemctl/, kubernetes: /docker |sysctl|Set-|Get-ItemProperty|systemctl/, linux: /docker |kubectl|Set-|Get-ItemProperty|Get-Net/, windows: /docker |kubectl|sudo|sysctl|sshd/ };
  const cases = [...Object.keys(P.DOCKER).map((id) => finding({ check_id: id })), ...Object.keys(P.K8S).map((id) => finding({ scope: 'k8s', platform: 'kubernetes', check_id: id, resource: { kind: id.includes('RBAC') ? 'ClusterRoleBinding' : 'Deployment', name: 'web', namespace: id.includes('RBAC') ? '' : 'prod', cluster: 'c1' } })),
    ...Object.entries(P.SERVER).map(([id, v]) => server(id, v.platform === 'linux' ? 'ubuntu 22.04' : 'windows 2022'))];
  for (const f of cases) { const all = commands(planOf(f)); assert.ok(all.length, f.check_id); for (const c of all) assert.doesNotMatch(c, foreign[f.platform], `${f.check_id}: ${c}`); }
});

test('the five parts are in order, and manual completion is never described as verification', () => {
  const p = planOf(server('LNX-SYS-001', 'ubuntu 22.04'));
  assert.deepStrictEqual(p.map((s) => s.id), ['confirm', 'assess', 'apply', 'prepare', 'verify']);
  assert.match(p[4].items.map((i) => i.text).join(), /only when a later configuration scan.*Marking a step complete verifies nothing/);
  assert.match(W.NOT_VERIFIED, /does not verify/);
});

test('change commands: only for a server with a verified OS that is failing now; unsafe names give no command at all', () => {
  const changes = (f) => commands(planOf(f)).filter((c) => /tee|chmod|Set-|reload/.test(c));
  assert.strictEqual(changes(server('LNX-SYS-001', 'ubuntu 22.04')).length, 1);
  assert.deepStrictEqual(changes(server('LNX-SYS-001', 'ubuntu 22.04', { state: 'stale' })), []);
  assert.deepStrictEqual(changes(server('WIN-CFG-001', 'windows 2022', { state: 'verified_fixed' })), []);
  assert.deepStrictEqual(changes(server('LNX-SYS-001', 'ubuntu 22.04', { os: { name: '', id: '', verified: false } })), []);
  assert.match(commands(planOf(server('LNX-SSH-002', 'ubuntu 22.04'))).join(), /reload ssh,/); assert.match(commands(planOf(server('LNX-SSH-002', 'rocky 9', { os: { name: 'Rocky 9', id: 'rocky', verified: true } }))).join(), /reload sshd,/);
  for (const name of ['api; rm -rf /', '$(reboot)', "a'b", '-v', 'a b', '']) assert.deepStrictEqual(commands(planOf(finding({ resource: { kind: 'Container', name, namespace: '', cluster: '' } }))), [], name);
  assert.deepStrictEqual(commands(planOf(finding({ scope: 'k8s', platform: 'kubernetes', check_id: 'K8S-001', resource: { kind: 'Deployment', name: 'web', namespace: 'x;y', cluster: 'c' } }))), []);
  assert.deepStrictEqual(commands(planOf(finding({ scope: 'k8s', platform: 'kubernetes', check_id: 'K8S-001', resource: { kind: 'Secret', name: 'web', namespace: '', cluster: 'c' } }))), []);
});

const PAGE = '<html><head><title>Pod Security Standards</title><meta property="article:modified_time" content="2026-10-16T10:00:00Z"></head><body><nav>menu</nav><script>alert("Privileged Pods disable")</script><p>Privileged Pods disable most security mechanisms and must be disallowed.</p>' + '<p>filler text for length. </p>'.repeat(20) + '</body></html>';
const cacheWith = (url, body, o = {}) => ({ storage: 'database', records: new Map([[url, { ok: { url, retrieved_ts: new Date(NOW - (o.ageDays || 0) * 86400000).toISOString(), title: 'T', body, updated: '2026-10-16', updated_basis: 'page', content_hash: 'h' }, previous_hash: o.previous || '', last_error: '' }]]) });
const wanted = P.wantedSources(P.playbook('kubernetes', 'K8S-001'));

test('a page is support only when retrieved and the quoted wording is on it; script text does not count', () => {
  const text = R.toText(PAGE); assert.strictEqual(text.updated, '2026-10-16'); assert.doesNotMatch(text.text, /alert\(|menu/);
  const ok = R.describe(wanted, cacheWith(wanted[0].url, text.text), NOW);
  assert.strictEqual(ok.sources[0].state, 'supports'); assert.match(ok.sources[0].supports[0].excerpt, /must be disallowed/); assert.deepStrictEqual(ok.conflicts, []);
  for (const k of ['publisher', 'title', 'url', 'applies', 'updated', 'retrieved_ts']) assert.ok(ok.sources[0][k], k);
  const none = R.describe(wanted, { storage: 'memory', records: new Map() }, NOW);
  assert.strictEqual(none.sources[0].state, 'not_retrieved'); assert.deepStrictEqual(none.sources[0].supports, []);
  const official = (d) => planOf(finding({ scope: 'k8s', platform: 'kubernetes', check_id: 'K8S-001' }), d).flatMap((s) => s.items).filter((i) => i.basis === 'official');
  assert.strictEqual(official(ok).length, 1); assert.deepStrictEqual(official(none), [], 'nothing is quoted from a page that was not retrieved');
});

test('stale, changed and no-longer-matching pages are stated as conflicts', () => {
  const gone = R.describe(wanted, cacheWith(wanted[0].url, 'This page was rewritten and says something else.'), NOW);
  assert.strictEqual(gone.sources[0].state, 'wording_missing'); assert.match(gone.conflicts.join(), /no longer on the page/);
  assert.match(R.describe(wanted, cacheWith(wanted[0].url, R.toText(PAGE).text, { ageDays: 40 }), NOW).conflicts.join(), /more than 30 days/);
  assert.match(R.describe(wanted, cacheWith(wanted[0].url, R.toText(PAGE).text, { previous: 'old' }), NOW).conflicts.join(), /has changed/);
});

test('a fixed version must stand on its own, and feeds that disagree for one release are a conflict', () => {
  assert.ok(R.exactAt('fixed in 3.0.2.', '3.0.2') >= 0);
  for (const t of ['fixed in 3.0.20', 'fixed in 13.0.2', 'fixed in 3.0.2-1ubuntu1', 'fixed in 3.0.2.1']) assert.strictEqual(R.exactAt(t, '3.0.2'), -1, t);
  const { feedConflicts } = require('../src/remediation/collect');
  assert.match(feedConflicts([{ distro: 'ubuntu:22.04', fixed_version: '1.1', source: 'a' }, { distro: 'ubuntu:22.04', fixed_version: '1.2', source: 'b' }])[0], /disagree for ubuntu:22.04/);
  assert.deepStrictEqual(feedConflicts([{ distro: 'ubuntu:22.04', fixed_version: '1.1' }, { distro: 'debian:12', fixed_version: '1.2' }]), []);
});

const reply = (status, headers, body) => ({ status, headers: { get: (k) => headers[k.toLowerCase()] || null }, body: (async function* () { yield Buffer.from(body || ''); }()) });
test('retrieval: https and allowed hosts only, redirects re-checked, size and type limited, off unless switched on', async () => {
  for (const bad of ['http://docs.docker.com/x', 'https://evil.test/', 'https://docs.docker.com.evil.test/', 'https://u:p@docs.docker.com/', 'https://docs.docker.com:8443/', 'https://127.0.0.1/', 'file:///etc/passwd', 'https://169.254.169.254/']) assert.strictEqual(R.allowed(bad), '', bad);
  assert.strictEqual(R.allowed('https://kubernetes.io/a?token=x#y'), 'https://kubernetes.io/a');
  const seen = []; const to = (loc) => async (url, opts) => { seen.push({ url, opts }); return reply(302, { location: loc }); };
  await assert.rejects(R.download('https://kubernetes.io/a', to('https://evil.test/steal')), /not allowed/); assert.strictEqual(seen.length, 1); assert.strictEqual(seen[0].opts.redirect, 'manual');
  assert.deepStrictEqual(Object.keys(seen[0].opts.headers), ['User-Agent', 'Accept']);
  await assert.rejects(R.download('https://kubernetes.io/a', async () => reply(200, { 'content-type': 'application/octet-stream' }, 'x')), /not a text page/);
  await assert.rejects(R.download('https://kubernetes.io/a', async () => reply(200, { 'content-type': 'text/html' }, 'x'.repeat(R.MAX_BYTES + 1))), /larger than the limit/);
  const t = Date.now(); R.toText('<script'.repeat(200000) + '<'.repeat(200000)); assert.ok(Date.now() - t < 2000, 'a hostile page cannot stall the parser');
  for (const [v, on] of [[undefined, false], ['', false], ['false', false], ['true', true]]) assert.strictEqual(R.enabled({ GUIDANCE_SOURCE_FETCH: v }), on);
});

// ------------------------------------------------------------------ verification comes only from later scans
const risk = (o = {}) => ({ scope: 'container', last_at: '2026-11-26 10:00:00.000', ...o });
test('states: only a later trusted observation verifies a fix', () => {
  const state = (r, later) => F.stateOf(r, { readable: true, ...later }, NOW).state;
  assert.strictEqual(state(risk(), { observed_at: '2026-11-26 10:00:00.000' }), 'failing', 'the failing scan itself verifies nothing');
  assert.strictEqual(state(risk(), { observed_at: '2026-11-26 11:00:00.000' }), 'verified_fixed');
  assert.strictEqual(state(risk({ last_at: '2026-11-20 10:00:00.000' }), { observed_at: '2026-11-20 10:00:00.000' }), 'stale', 'silence is not a fix');
  assert.strictEqual(state(risk({ last_at: '2026-11-20 10:00:00.000' }), { observed_at: '' }), 'stale');
  assert.strictEqual(F.stateOf(risk(), { readable: false }, NOW).state, 'unverifiable');
  const srv = risk({ scope: 'server' }); const row = (status, at) => ({ server: { status, at, setting: 's', observed: '2', expected: '2' } });
  assert.strictEqual(state(srv, row('pass', '2026-11-26 11:00:00.000')), 'verified_fixed');
  assert.strictEqual(state(srv, row('pass', '2026-11-26 09:00:00.000')), 'failing', 'an earlier pass is not a later one');
  assert.strictEqual(state(srv, row('not_evaluated', '2026-11-26 11:00:00.000')), 'not_evaluated');
  assert.strictEqual(state(srv, row('fail', '2026-11-26 11:00:00.000')), 'failing');
});

test('coverage never shows a platform as supported without data, and macOS is not assessed', () => {
  const c = F.coverageOf({ server: [], containers: [], k8s: null, hosts: [{ asset_id: 'm', hostname: 'mac', os_name: 'macOS', os_version: '15' }] }, NOW);
  assert.deepStrictEqual(c.platforms.map((p) => [p.platform, p.state]), [['linux', 'no_data'], ['windows', 'no_data'], ['docker', 'no_data'], ['kubernetes', 'unavailable']]);
  assert.match(c.server_hosts.rows[0].why, /macOS is not assessed/);
});

// ------------------------------------------------------------------ unreadable results (migration 027) and empty data
const SCAN_AT = '2026-11-26 11:00:00.000';
const HOSTS = ['a', 'b', 'c'].map((id) => ({ asset_id: id, hostname: 'host-' + id, os_name: 'Ubuntu', os_version: '22.04' }));
const receipt = (id, o = {}) => ({ asset_id: id, hostname: 'host-' + id, supported: 1, first_check: 'LNX-SYS-001', message: 'server configuration scan: 8 checks, 0 failed', at: SCAN_AT, ...o });
const result = (id, status = 'pass', at = SCAN_AT) => ({ asset_id: id, check_id: 'LNX-SYS-001', platform: 'linux', status, at });
const cover = (o) => F.coverageOf({ server: [], containers: [], k8s: [], hosts: HOSTS, receipts: [], ...o }, NOW);
const statuses = (c) => c.server_hosts.rows.map((r) => [r.asset_id, r.status]);

test('a failed results query names the action, and Kubernetes findings keep working', async () => {
  const fail = (code, name) => `clickhouse: Code: ${code}. DB::Exception: x. (${name})`;
  for (const [msg, want] of [[fail(60, 'UNKNOWN_TABLE'), /does not exist\. Apply .*027_config_assessment\.sql/], [fail(497, 'ACCESS_DENIED'), /may not read .*config_assessment\.grant\.sql/], [fail(47, 'UNKNOWN_IDENTIFIER'), /does not have the columns of migration 027/], ['fetch failed', /not recognised/]]) assert.match(F.resultsProblem(new Error(msg)), want, msg);
  const k8sRisk = { scope: 'k8s', check_id: 'K8S-001', resource_kind: 'Deployment', resource_name: 'web', namespace: 'prod', cluster: 'c1', asset_id: '', check_title: 't', sev: 'high', seen: 'privileged', last_at: '2026-11-26 10:00:00.000', first_at: '2026-11-26 10:00:00.000', records: 1 };
  const quiet = console.error; console.error = () => {};
  try {
    await withDb((sql) => {
      if (sql.includes('siem.host_config_checks')) throw new Error(fail(60, 'UNKNOWN_TABLE'));
      if (sql.includes('siem.config_risks')) return [k8sRisk];
      if (sql.includes('siem.k8s_resources')) return [{ cluster: 'c1', namespace: 'prod', kind: 'Deployment', name: 'web', at: '2026-11-26 10:00:00.000' }];
      if (sql.includes("family = 'inventory.config'")) return [receipt('a')];
      if (sql.includes('siem.assets')) return HOSTS;
      return [];
    }, async () => {
      const out = await F.load(NOW);
      assert.deepStrictEqual(out.findings.map((f) => [f.platform, f.state]), [['kubernetes', 'failing']]);
      assert.deepStrictEqual(out.coverage.platforms.map((p) => p.state), ['unavailable', 'unavailable', 'no_data', 'receiving']);
      assert.strictEqual(out.notes.length, 1); assert.match(out.notes[0], /migration 027\) could not be read\. The table siem\.host_config_checks does not exist/);
      assert.deepStrictEqual(statuses(out.coverage), [['a', 'results_unreadable'], ['b', 'no_scan'], ['c', 'no_scan']]);
      assert.match(out.coverage.platforms[0].text, /did receive scans from 1 Linux server host/); assert.match(out.coverage.platforms[1].text, /No Windows Server scan is recorded/);
      assert.match(out.coverage.server_hosts.limitation, /no host counts as assessed/);
    });
  } finally { console.error = quiet; }
});

test('when neither results nor receipts nor hosts can be read, the limitation is stated instead of a list', () => {
  for (const o of [{ server: null, receipts: null }, { hosts: null }]) { const s = cover(o).server_hosts; assert.strictEqual(s.rows, null); assert.match(s.limitation, /cannot be determined/); }
  assert.match(cover({ receipts: null }).server_hosts.limitation, /cannot be told apart/);
  assert.deepStrictEqual(statuses(cover({ receipts: null })), [['a', 'no_result'], ['b', 'no_result'], ['c', 'no_result']]);
});

test('empty data is not assessed, and scans that arrived without stored results are not reported as never sent', () => {
  const empty = cover({});
  assert.deepStrictEqual(empty.platforms.slice(0, 2).map((p) => [p.state, p.results.pass]), [['no_data', 0], ['no_data', 0]]);
  assert.deepStrictEqual(statuses(empty), [['a', 'no_scan'], ['b', 'no_scan'], ['c', 'no_scan']]);
  const lost = cover({ receipts: [receipt('a')] });
  assert.deepStrictEqual(lost.platforms.slice(0, 2).map((p) => p.state), ['not_stored', 'no_data']); assert.strictEqual(statuses(lost)[0][1], 'not_stored');
  assert.strictEqual(cover({ receipts: [receipt('a', { at: '2026-11-26 11:59:00.000' })] }).server_hosts.rows[0].status, 'pending');
});

test('each host is judged on its own results: only a recent pass or fail counts as assessed', () => {
  const c = cover({ server: [result('a'), result('b', 'not_evaluated'), result('c', 'pass', '2026-11-20 11:00:00.000')], receipts: [receipt('a'), receipt('b')] });
  assert.deepStrictEqual(statuses(c), [['b', 'not_evaluated'], ['c', 'stale']]); assert.strictEqual(c.server_hosts.total, 3); assert.strictEqual(c.server_hosts.limitation, '');
  const onlyUnknown = cover({ server: [result('a', 'not_evaluated')] });
  assert.match(onlyUnknown.platforms[0].text, /not a passed assessment/);
  const newer = cover({ server: [result('a', 'pass', '2026-11-26 08:00:00.000'), result('b'), result('c')], receipts: [receipt('a')] });
  assert.deepStrictEqual(statuses(newer), [['a', 'not_stored']], 'an older stored pass does not cover a newer scan that was lost');
  const unsupported = cover({ receipts: [receipt('a', { supported: 0, first_check: '', message: 'server configuration not assessed: fedora 40 is not supported' })] });
  assert.strictEqual(unsupported.server_hosts.rows[0].status, 'unsupported'); assert.match(unsupported.server_hosts.rows[0].why, /fedora 40 is not supported/);
});

async function withDb(rows, fn) {
  const real = { q: ch.query, i: ch.insert, a: audit.log }; const inserted = []; const audited = [];
  ch.query = async (sql) => rows(sql); ch.insert = async (t, r) => { inserted.push({ t, r }); }; audit.log = (req, action, target, detail) => audited.push({ action, target, detail });
  try { return await fn(inserted, audited); } finally { ch.query = real.q; ch.insert = real.i; audit.log = real.a; }
}
const req = (body) => ({ body, user: { name: 'ana', role: 'analyst' } });

test('step marks, feedback and source retrieval are recorded and audited; marks change no finding', () => withDb(() => [], async (inserted, audited) => {
  const plan = [{ id: 'apply' }];
  assert.strictEqual((await W.markStep(req({ step: 'nope', state: 'completed' }), 'cfg:x', plan)).__status, 400);
  assert.strictEqual((await W.markStep(req({ step: 'apply', state: 'verified' }), 'cfg:x', plan)).__status, 400, 'nobody can mark something verified');
  assert.ok((await W.markStep(req({ step: 'apply', state: 'completed' }), 'cfg:x', plan)).ok);
  assert.ok((await W.feedback(req({ rating: 'wrong', note: 'n' }), 'cfg:x')).ok);
  assert.deepStrictEqual([...new Set(inserted.map((x) => x.t))], ['recommendation_actions'], 'nothing but the history is written');
  assert.deepStrictEqual(audited.map((a) => a.action), ['remediation.step', 'remediation.feedback']); assert.match(audited[0].detail, /not verification/);
  const before = process.env.GUIDANCE_SOURCE_FETCH; delete process.env.GUIDANCE_SOURCE_FETCH;
  try { assert.strictEqual((await W.retrieve(req({}), 'cfg:x', ['https://kubernetes.io/a'])).__status, 409); } finally { if (before !== undefined) process.env.GUIDANCE_SOURCE_FETCH = before; }
  process.env.GUIDANCE_SOURCE_FETCH = 'true'; const real = global.fetch; global.fetch = async () => { const e = new Error('x'); e.cause = { code: 'ENOTFOUND' }; throw e; };
  try { const out = await W.retrieve(req({}), 'cfg:x', ['https://kubernetes.io/a']); assert.deepStrictEqual(out.results.map((r) => r.status), ['failed']); assert.strictEqual(audited.at(-1).action, 'guidance.sources'); assert.match(audited.at(-1).detail, /ENOTFOUND/); }
  finally { global.fetch = real; R._memory.clear(); delete process.env.GUIDANCE_SOURCE_FETCH; }
}));

test('routes: reading needs read, marking and retrieval need triage, AI needs ai', () => {
  const r = {}; require('../src/routes/configfindings')({ get: (p, ...f) => { r['GET ' + p] = f[0]; }, post: (p, ...f) => { r['POST ' + p] = f[0]; } }, (perm, fn) => [perm, fn]);
  assert.deepStrictEqual(r, { 'GET /config/findings': 'read', 'GET /config/finding': 'read', 'POST /config/finding/sources': 'triage', 'POST /config/finding/step': 'triage', 'POST /config/finding/feedback': 'triage', 'POST /config/finding/ai': 'ai', 'POST /config/finding/ai-cancel': 'ai', 'GET /config/finding/ai-job': 'read' });
});

test('recommendations never give a server container advice, or a container server advice', () => {
  const R2 = require('../src/recommend/rules');
  const row = (id) => ({ check_id: id, title: 't', top_severity: 'high', remediation: 'Set the value.', reference: '', resource_count: 1, resources: [['', '', id.startsWith('LNX') ? 'Host' : 'Container', 'x', '']], first_at: '2026-11-26 10:00:00', last_at: '2026-11-26 10:00:00' });
  const text = (rec) => JSON.stringify(rec.actions) + JSON.stringify(rec.steps || rec.next || rec) ;
  const [server] = R2.configuration([row('LNX-SSH-002')], { assets: new Map(), attributes: new Map() });
  const [container] = R2.configuration([row('CTR-001')], { assets: new Map(), attributes: new Map() });
  assert.doesNotMatch(text(server), /manifest|compose|workload|cluster resources/i); assert.match(text(server), /operating system/);
  assert.doesNotMatch(text(container), /Group Policy|operating system/);
});
