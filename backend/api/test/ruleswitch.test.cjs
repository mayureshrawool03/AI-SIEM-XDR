'use strict';
// MITRE coverage and OWASP results when the Wazuh rules are switched off, and the ATT&CK version recorded with the technique map
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { wazuhRulesState } = require('../src/ruleswitch');
const O = require('../src/owasp/model');
const A = require('../src/attack/model');

const BACKEND = path.join(__dirname, '..', '..');

test('the API reads the rule switch exactly as the processor does (shared cases)', () => {
  for (const [env, on] of JSON.parse(fs.readFileSync(path.join(BACKEND, 'tests', 'wazuh_switch_cases.json'), 'utf8'))) assert.strictEqual(wazuhRulesState(env).state !== 'off', on, JSON.stringify(env));
  assert.strictEqual(wazuhRulesState({}).state, 'unconfirmed'); assert.match(wazuhRulesState({}).note, /overstated/); assert.strictEqual(wazuhRulesState({ WAZUH_RULES_ENABLED: 'true' }).state, 'on');
});

test('with the rules off, a category only they can detect is not monitored, never "no matching evidence"', () => {
  const telemetry = Object.fromEntries(Object.keys(O.CATALOG.telemetry).map((k) => [k, { state: 'receiving', hosts: 1 }]));
  const sources = Object.fromEntries(O.SOURCES.map((s) => [s, 'ok']));
  const onlyWazuh = { ...O.CATALOG, mappings: O.CATALOG.mappings.filter((m) => m.id.startsWith('web-')) };
  const injection = (state, items = []) => O.stateOf('A05', items, sources, telemetry, O.activeCatalog(state, onlyWazuh));
  assert.strictEqual(injection('on').state, 'no_evidence'); assert.strictEqual(injection('unconfirmed').state, 'no_evidence');
  const off = injection('off'); assert.strictEqual(off.state, 'not_monitored'); assert.match(off.why, /switched off/);
  assert.strictEqual(injection('off', [{ status: 'open' }]).state, 'evidence', 'an older alert stays visible');
  const active = O.activeCatalog('off');
  assert.ok(active.mappings.some((m) => m.id === 'log-cleared'), 'a platform rule also raises it');
  assert.ok(!active.mappings.some((m) => m.id.startsWith('web-')) && active.mappings.some((m) => m.id === 'auth-failure'));
});

test('the ATT&CK version is shown only while the record matches the map file', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'attack-')); const file = path.join(dir, 'mitre_map.json');
  try {
    fs.writeFileSync(file, '{"T1110":{"name":"Brute Force","tactics":["credential-access"]}}');
    assert.strictEqual(A.recordedVersion(file), null, 'no record');
    const meta = (o) => fs.writeFileSync(path.join(dir, 'mitre_map.meta.json'), JSON.stringify({ attack_version: 'v17.1', map_sha256: crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex'), ...o }));
    meta(); assert.strictEqual(A.recordedVersion(file).attack_version, 'v17.1');
    meta({ attack_version: 'latest' }); assert.strictEqual(A.recordedVersion(file), null);
    meta(); fs.appendFileSync(file, ' '); assert.strictEqual(A.recordedVersion(file), null, 'the map changed after the record was made');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  A.useMap({ T1110: { name: 'Brute Force', tactics: [] } });
  assert.strictEqual(A.version({ ATTACK_VERSION: 'v12' }, { attack_version: 'v17.1' }).version, 'v17.1'); assert.match(A.version({ ATTACK_VERSION: 'v12' }, { attack_version: 'v17.1' }).note, /says v12/);
  assert.strictEqual(A.version({}, null).version, '');
});
