'use strict';
// Configuration findings and remediation wording (public/config.js, remediation.js, guidance.js)
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

test('platform filters and states: unknown values are dropped, and nothing reads as secure', async () => {
  const C = await import('../public/config.js');
  assert.deepStrictEqual(C.PLATFORMS.map((p) => p[1]), ['All platforms', 'Servers', 'Docker', 'Kubernetes']);
  assert.deepStrictEqual(C.filtersOf({ platform: 'mac', state: 'secure', check: "x' OR 1", severity: 'urgent' }), { platform: '', state: '', check: '', severity: '', q: '' });
  assert.ok(C.covers('server', 'windows') && C.covers('server', 'linux') && !C.covers('docker', 'linux'));
  assert.strictEqual(C.stateInfo('new thing')[1], 'State unknown'); assert.strictEqual(C.coverageInfo('no_data')[1], 'Not assessed: no data');
  for (const s of ['failing', 'verified_fixed', 'stale', 'not_evaluated', 'unverifiable']) assert.doesNotMatch(C.stateInfo(s)[1], /secure|compliant|safe/i);
});

test('missing server data is never shown as assessed', async () => {
  const C = await import('../public/config.js');
  assert.strictEqual(C.coverageInfo('not_stored')[1], 'Not assessed: results missing');
  for (const none of [undefined, null, { rows: null, limitation: '' }]) assert.match(C.hostsView(none).warning, /not reported/);
  assert.strictEqual(C.hostsView({ rows: null, limitation: 'why and what to do' }).warning, 'why and what to do');
  const v = C.hostsView({ rows: [{ hostname: 'w', os: 'Ubuntu 22.04', why: 'No scan.' }], total: 3, limitation: 'receipts only' });
  assert.deepStrictEqual(v, { warning: 'receipts only', summary: '1 of 3 enrolled host(s) without a current server configuration assessment', lines: ['w (Ubuntu 22.04): No scan.'] });
});

test('the four kinds of content are labelled apart, and a mark is never verification', async () => {
  const R = await import('../public/remediation.js'); const G = await import('../public/guidance.js');
  assert.deepStrictEqual(Object.values(R.BASIS).map((b) => b[1]), ['Verified product data', 'Official source', 'General guidance']);
  assert.match(G.AI_NOTE, /^AI-generated suggestion/); assert.strictEqual(R.markLabel('completed'), 'Marked completed (not verified)');
  assert.match(R.sourceState({ state: 'not_retrieved' })[1], /not retrieved or checked/); assert.match(R.sourceState({ state: 'whatever' })[1], /Reference only/);
  assert.deepStrictEqual(G.byPhase([{ text: 'b', phase: 'verify' }, { text: 'a', phase: 'confirm' }, { text: 'c' }, { text: 'd', phase: 'exploit' }]).map((g) => [g.id, g.steps.length]), [['confirm', 1], ['verify', 1], ['', 2]]);
});

test('everything the new pages import is exported', () => {
  const read = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
  for (const page of ['configpage.js', 'planview.js', 'remediationpage.js', 'guidancepanel.js']) {
    for (const [, names, file] of read(page).matchAll(/import \{([^}]+)\} from '\.\/([\w.]+)'/g)) for (const n of names.split(',').map((x) => x.trim())) assert.match(read(file), new RegExp(`export (async )?(function|const|class|let) ${n}\\b|export \\{[^}]*\\b${n}\\b`), `${page}: ${n} from ${file}`);
    for (const [, alias, file] of read(page).matchAll(/import \* as (\w+) from '\.\/([\w.]+)'/g)) for (const [, n] of read(page).matchAll(new RegExp(`\\b${alias}\\.([A-Za-z_]+)`, 'g'))) assert.match(read(file), new RegExp(`export (function|const) ${n}\\b`), `${page}: ${alias}.${n}`);
  }
  assert.match(read('app.js'), /if \(f\.finding\) return configFindingPage/);
});
