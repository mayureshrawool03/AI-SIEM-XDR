'use strict';
const test = require('node:test');
const assert = require('node:assert');
const load = import('../public/recommendations.js');
const item = (o) => ({ id: 'REC-1', category: 'vulnerability', severity: 'high', status: 'new', confidence: 'high', last_ts: '', hosts: [{ id: 'a1', name: 'web-01' }], potential: [], counts: { known_hosts: 1, potential_hosts: 0, known_users: 0 }, new_evidence: [], cves: ['CVE-2024-0001'], exposure: 'listening', ...o });

test('filters: unknown exposure values fall back to none; the CVE filter is trimmed and bounded', async () => {
  const R = await load;
  assert.strictEqual(R.filtersOf({ exposure: 'bogus' }).exposure, ''); assert.strictEqual(R.filtersOf({ exposure: 'listening' }).exposure, 'listening');
  assert.strictEqual(R.filtersOf({ cve: '  CVE-2024-0001 ' }).cve, 'CVE-2024-0001'); assert.strictEqual(R.filtersOf({ cve: 'x'.repeat(100) }).cve.length, 40);
  assert.strictEqual(R.isFiltered(R.filtersOf({ cve: 'CVE-1' })), true); assert.strictEqual(R.isFiltered(R.filtersOf({})), false);
});
test('CVE and exposure filters only match vulnerability items that carry them', async () => {
  const R = await load; const c = (f) => R.filtersOf({ status: 'all', ...f });
  const a = item({}); const b = item({ id: 'REC-2', cves: ['CVE-2023-9999'], exposure: 'no_match' }); const other = item({ id: 'REC-3', category: 'incident', cves: undefined, exposure: undefined });
  assert.deepStrictEqual(R.apply([a, b, other], c({ cve: 'cve-2024' })).map((x) => x.id), ['REC-1'], 'case-insensitive partial match');
  assert.deepStrictEqual(R.apply([a, b, other], c({ exposure: 'no_match' })).map((x) => x.id), ['REC-2']);
  assert.deepStrictEqual(R.apply([a, b, other], c({ exposure: 'listening', cve: '2024' })).map((x) => x.id), ['REC-1']);
});
test('sorting by exposure puts listening first and non-vulnerabilities last', async () => {
  const R = await load;
  const items = [item({ id: 'REC-3', category: 'incident', exposure: undefined }), item({ id: 'REC-2', exposure: 'no_match' }), item({ id: 'REC-1', exposure: 'listening' }), item({ id: 'REC-4', exposure: 'unknown' })];
  assert.deepStrictEqual(R.apply(items, R.filtersOf({ status: 'all', sort: 'exposure' })).map((x) => x.id), ['REC-1', 'REC-4', 'REC-2', 'REC-3']);
});
