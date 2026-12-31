'use strict';
// Server Configuration Risk page logic (public/cfgrisk.js): filters, labels, score explanation. No DOM.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

test('filters keep known values only; nothing unknown reaches the API query', async () => {
  const C = await import('../public/cfgrisk.js');
  const f = C.filtersOf({ severity: 'urgent', level: 'safe', kind: 'x', status: "open' OR 1", category: 'updates', environment: 'production', host: 'a'.repeat(300), q: 'ssh', demo: 'both' });
  assert.deepStrictEqual(f, { severity: '', category: 'updates', level: '', kind: '', status: '', environment: 'production', host: 'a'.repeat(200), q: 'ssh', demo: '' });
  assert.strictEqual(C.apiQuery({ a: '', b: 'x', c: undefined }), 'b=x');
  assert.ok(C.idOk('CRK-' + 'a'.repeat(20)) && !C.idOk('CRK-zz') && !C.idOk('../x'));
});

test('no label says secure, safe or compliant; an absent score is "not scored", not a clean result', async () => {
  const C = await import('../public/cfgrisk.js');
  for (const [k] of C.LEVELS) assert.doesNotMatch(C.levelInfo(k)[1], /\b(secure|safe|compliant)\b/i);
  assert.match(C.levelInfo('none')[2], /not proof that the host is secure/); assert.match(C.levelInfo('unknown')[2], /not a clean result/);
  assert.strictEqual(C.levelInfo('whatever')[1], 'Not scored');
  assert.strictEqual(C.coverageInfo('none')[1], 'No data'); assert.strictEqual(C.coverageInfo('weird')[1], 'Unavailable');
  assert.strictEqual(C.kindTone('telemetry'), 'b-muted'); assert.strictEqual(C.kindTone('x'), 'b-muted');
});

test('the score explanation restates the API numbers and says when criticality was not set', async () => {
  const C = await import('../public/cfgrisk.js'); const method = { scale: '0 to 100', formula: 'sum x factor' };
  assert.match(C.explainScore({ score: 33, base_score: 25, points_total: 25, criticality_factor: 1.3, criticality: 'critical' }, method).join(' '), /criticality factor 1.3 \(set to "critical"\).*score 33 \(25 before/);
  assert.match(C.explainScore({ score: 25, base_score: 25, points_total: 25, criticality_factor: 1, criticality: '' }, method).join(' '), /not set, so 1.0/);
  assert.match(C.explainScore({ score: null }, method).join(' '), /not scored/);
  assert.strictEqual(C.contributionText({ points: 26, parts: { severity: 'high', severity_points: 25, confidence_factor: 0.8, exploitability_factor: 1.3 } }), '26 = 25 (high) x 0.8 confidence x 1.3 exploitability');
});

test('the page is wired into the console: nav entry, page table, and every external link is https-only', () => {
  const app = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8'); const page = fs.readFileSync(path.join(__dirname, '../public/cfgriskpage.js'), 'utf8');
  assert.match(app, /\['config-risk', 'Server Configuration Risk'\]/); assert.match(app, /'config-risk': \(f\) => cfgRiskPage/);
  assert.match(page, /\/\^https:\\\/\\\//); assert.doesNotMatch(page, /innerHTML/);
});
