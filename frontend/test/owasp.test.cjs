'use strict';
// OWASP page logic (public/owasp.js)
const test = require('node:test');
const assert = require('node:assert');
const load = () => import('../public/owasp.js');

test('the address is cleaned: unknown filters are dropped, and an old link naming a version is ignored', async () => {
  const O = await load();
  const c = O.filtersOf({ range: '1y', version: '2021', cat: 'A11', category: 'x', finding: 'OWF-nope', state: 'secure', source: 'x', relation: 'guess', severity: 'huge', q: 'y'.repeat(300) });
  assert.deepStrictEqual([c.range, c.version, c.cat, c.category, c.finding, c.state, c.source, c.relation, c.severity, c.q.length], ['7d', undefined, '', '', '', '', '', '', '', 100]);
  assert.strictEqual(O.apiQuery(O.filtersOf({ version: '2021' })), 'range=7d'); assert.strictEqual(O.apiQuery(O.filtersOf({ asset: 'a b' })), 'range=7d&asset=a+b');
  assert.strictEqual(O.filtersOf({ finding: 'OWF-' + 'a'.repeat(20) }).finding.length, 24);
});

test('no state or label calls a category secure, passed or compliant', async () => {
  const O = await load();
  assert.deepStrictEqual(Object.values(O.STATE).map((s) => s.label), ['Evidence found', 'No matching evidence found', 'Data is stale', 'Not monitored', 'Data unavailable']);
  for (const s of Object.values(O.STATE)) assert.doesNotMatch(s.label, /secure|pass|compliant|safe|ok/i);
  assert.strictEqual(O.stateInfo('something new').label, 'Data unavailable', 'an unknown state is never shown as fine');
  assert.match(O.coverageSentence({ evidence: 5, no_evidence: 4, not_monitored: 1, unavailable: 0 }), /1 is not monitored.*not a security score/);
});

test('evidence filters hide items and categories but never change a result', async () => {
  const O = await load();
  const cats = [{ id: 'A01', state: 'evidence', priority: 'high', facets: [{ source: 'config', relation: 'direct', severity: 'high', open: true, n: 2 }] }, { id: 'A05', state: 'no_evidence', priority: 'none', facets: [] }];
  const f = (x) => O.filterCategories(cats, O.filtersOf(x)).map((c) => `${c.id}:${c.state}`);
  assert.deepStrictEqual(f({}), ['A01:evidence', 'A05:no_evidence']); assert.deepStrictEqual(f({ source: 'config' }), ['A01:evidence']); assert.deepStrictEqual(f({ state: 'no_evidence' }), ['A05:no_evidence']); assert.deepStrictEqual(f({ source: 'alerts' }), []);
  const items = [{ source: 'alerts', relation: 'direct', severity: 'high', open: false, title: 'SQL', underlying: 'wazuh-31164', evidence: '', mapping_id: 'web-sql-injection', hosts: [{ name: 'web-01' }] }];
  assert.strictEqual(O.filterEvidence(items, O.filtersOf({ q: '31164' })).length, 1); assert.strictEqual(O.filterEvidence(items, O.filtersOf({ q: 'WEB-01' })).length, 1); assert.strictEqual(O.filterEvidence(items, O.filtersOf({ open: '1' })).length, 0);
});

test('an empty list says why: filtered, not monitored, unavailable or nothing found', async () => {
  const O = await load(); const none = O.filtersOf({});
  assert.strictEqual(O.evidenceEmpty({}, 3, 3, none), null);
  assert.strictEqual(O.evidenceEmpty({ state: 'evidence' }, 0, 3, O.filtersOf({ severity: 'low' })).title, 'No evidence matches these filters');
  for (const [state, title] of [['no_evidence', 'No matching evidence found'], ['not_monitored', 'Not monitored'], ['unavailable', 'Data unavailable']]) assert.deepStrictEqual(O.evidenceEmpty({ state, why: 'because' }, 0, 0, none), { title, hint: 'because', clear: false });
  assert.match(O.overviewEmpty(0, O.filtersOf({ source: 'ueba' })).hint, /says nothing about categories that are not monitored/);
});

// not imported here: lib.js starts a timer for the browser, which would keep the test process running. The imports are checked as text instead
test('everything the page imports is exported, and the console routes to the page', () => {
  const read = (f) => require('fs').readFileSync(require('path').join(__dirname, '..', 'public', f), 'utf8');
  const page = read('owasppage.js');
  for (const [, names, file] of page.matchAll(/import \{([^}]+)\} from '\.\/([\w.]+)'/g)) for (const n of names.split(',').map((x) => x.trim())) assert.match(read(file), new RegExp(`export (async )?(function|const|class|let) ${n}\\b`), `${n} from ${file}`);
  for (const [, n] of page.matchAll(/\bO\.([A-Za-z_]+)/g)) assert.match(read('owasp.js'), new RegExp(`export (function|const) ${n}\\b`), n);
  assert.match(read('app.js'), /\['owasp', 'OWASP Top 10'\]/); assert.match(read('app.js'), /owasp: \(f\) => owaspPage\(/);
});

test('the console offers no version choice and names no other edition; the detail view is shared with the alert drawer', () => {
  const read = (f) => require('fs').readFileSync(require('path').join(__dirname, '..', 'public', f), 'utf8');
  for (const f of ['owasp.js', 'owasppage.js', 'owaspfinding.js']) assert.doesNotMatch(read(f), /2021|needs_version|OWASP_VERSION|chooseVersion/, f);
  const view = read('owaspfinding.js');
  for (const [, names, file] of view.matchAll(/import \{([^}]+)\} from '\.\/([\w.]+)'/g)) for (const n of names.split(',').map((x) => x.trim())) assert.match(read(file), new RegExp(`export (async )?(function|const|class|let) ${n}\\b`), `${n} from ${file}`);
  for (const [, n] of view.matchAll(/\bO\.([A-Za-z_]+)/g)) assert.match(read('owasp.js'), new RegExp(`export (function|const) ${n}\\b`), n);
  assert.match(read('app.js'), /owaspAlertSection\(a, d\.owasp\)/);
});

test('Slack form: OWASP needs a severity and a status; delivery failures are stated', async () => {
  const SL = await import('../public/slack.js');
  const base = { enabled: false, notify_updates: true, min_severity: 'high', categories: [], cooldown_hours: '12', max_per_hour: '20' }; const limits = { cooldown_hours: [1, 168], max_per_hour: [1, 200] };
  assert.match(SL.readForm({ ...base, owasp: { enabled: true, severities: [], statuses: ['new'] } }, limits).error, /at least one severity/);
  const ok = SL.readForm({ ...base, owasp: { enabled: true, severities: ['critical'], statuses: ['new'] } }, limits).settings;
  assert.match(SL.reviewLines({ ...base, owasp: { enabled: false } }, ok, '#c', {}).join(' '), /OWASP alerts will be switched ON.*recorded and not posted/);
  assert.strictEqual(SL.failureText({ counts: { sent: 3 }, deliveries: [] }), '');
  assert.match(SL.failureText({ counts: { dead: 2 }, deliveries: [{ status: 'pending', error: 'HTTP 500' }], last_failure: { error: 'no AI' } }), /2 message\(s\) could not be delivered.*waiting to be tried again.*no AI/);
});

test('the page warns unless the Wazuh rules are known to be on', async () => {
  const { rulesWarning } = await import('../public/owasp.js');
  assert.strictEqual(rulesWarning({ state: 'on', note: 'x' }), ''); assert.strictEqual(rulesWarning(undefined), ''); assert.strictEqual(rulesWarning({ state: 'off', note: 'off.' }), 'off.');
});
