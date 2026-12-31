'use strict';
// Page moves, drill-down targets and pipeline status wording (public/nav.js), and that the console uses them
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const load = () => import('../public/nav.js');
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');

test('old links go to the new place and keep their filters', async () => {
  const N = await load();
  assert.deepStrictEqual(N.movedRoute('overview', { tab: 'activity', range: '7d', asset: 'a1' }), { page: 'security-events', f: { tab: 'trends', range: '7d', asset: 'a1' } });
  assert.deepStrictEqual(N.movedRoute('security-events', { tab: 'response', status: 'requested', severity: 'high' }), { page: 'response', f: { status: 'requested' } });
  assert.deepStrictEqual(N.movedRoute('soc', { tab: 'health', range: '24h' }), { page: 'data-health', f: { tab: 'sources', range: '24h' } });
  assert.deepStrictEqual(N.movedRoute('soc', { tab: 'coverage' }), { page: 'data-health', f: { tab: 'coverage' } });
  for (const [p, f] of [['overview', {}], ['security-events', { tab: 'investigations' }], ['soc', { tab: 'signals' }], ['assets', { tab: 'health' }]]) assert.strictEqual(N.movedRoute(p, f), null);
  // a moved page never moves again (no redirect loop)
  for (const from of [['overview', { tab: 'activity' }], ['security-events', { tab: 'response' }], ['soc', { tab: 'health' }]]) { const to = N.movedRoute(...from); assert.strictEqual(N.movedRoute(to.page, to.f), null); }
});

test('a compliance card keeps its framework', async () => {
  const N = await load(); const app = pub('app.js');
  for (const [name, id] of [['PCI DSS', 'pci_dss'], ['GDPR', 'gdpr'], ['HIPAA', 'hipaa'], ['NIST 800-53', 'nist_800_53'], ['TSC', 'tsc']]) { assert.strictEqual(N.complianceId(name), id); assert.ok(app.includes(`'${id}'`), id + ' is a tab of the compliance page'); }
  assert.strictEqual(N.complianceId('constructor'), '');
  assert.match(app, /go\('compliance', \{ \.\.\.R, framework: complianceId\(x\.k\) \}\)/);
  assert.match(app, /'Distinct packages', href\('hygiene', \{ tab: 'software' \}\)/); assert.match(app, /'Running processes', href\('hygiene', \{ tab: 'processes' \}\)/);
});

test('a service that was not checked is unknown, never up or down', async () => {
  const N = await load();
  for (const d of [{}, null, { services: {} }]) assert.deepStrictEqual(N.serviceRows(d).map((r) => r.state), ['unknown', 'unknown', 'unknown', 'unknown']);
  assert.match(N.serviceRows({ services: { ingest: 'down', kafka: 'unknown' } })[2].how, /Not checked/);
  assert.strictEqual(N.serviceState('weird')[0], 'Unknown');
  assert.match(N.lagText(undefined), /could not be read/); assert.match(N.lagText(1.9e9), /No event is stored/); assert.strictEqual(N.lagText(30), '30 seconds ago'); assert.strictEqual(N.lagText(7200), '2 hours ago');
});

test('the console has no hard-coded status, no removed tab and no link to the old places', () => {
  const app = pub('app.js');
  assert.ok(!app.includes("row('ClickHouse', true)") && !app.includes('overviewActivity') && !app.includes('Ingest → Kafka'));
  assert.ok(!/\['activity', 'Alert activity'\]/.test(app) && !/\['response', 'Response actions'\]\]\)/.test(app));
  for (const f of fs.readdirSync(path.join(__dirname, '..', 'public')).filter((x) => x.endsWith('.js') && x !== 'nav.js')) assert.doesNotMatch(pub(f), /tab: 'response'|tab=response|tab=activity/, f);
  assert.match(app, /'data-health': dataHealthPage, response: responsePage,/); assert.match(app, /const moved = movedRoute\(/);
  assert.ok(!fs.existsSync(path.join(__dirname, '..', 'public', 'deploy.js')));
});
