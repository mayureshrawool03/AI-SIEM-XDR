'use strict';
// Refresh interval of an automatic threat feed (src/tifeed.js): a 5-minute schedule is accepted and stored as interval_min; hours keep working exactly as before; nothing else is accepted by accident.
const test = require('node:test');
const assert = require('node:assert');
const T = require('../src/tifeed.js');

const FEODO = 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt';
const body = (o = {}) => ({ feed: 'Feodo-Tracker-recommended-IPs', url: FEODO, format: 'text', ioc_type: 'ip', ...o });

test('5 minutes is saved as interval_min with interval_h = 1 beside it', () => {
  const v = T.validateSource(body({ interval_min: 5 }));
  assert.strictEqual(v.ok, true, JSON.stringify(v.errors));
  assert.strictEqual(v.value.interval_min, 5);
  assert.strictEqual(v.value.interval_h, 1);                       // what a worker from before migration 039 reads: hourly, never faster
  assert.strictEqual(T.intervalMinutes(v.value), 5);
});

test('the console sends minutes as a string and it is accepted; hours still work and leave interval_min at 0', () => {
  assert.strictEqual(T.validateSource(body({ interval_min: '5' })).value.interval_min, 5);
  const h = T.validateSource(body({ interval_h: 6 }));
  assert.deepStrictEqual([h.value.interval_h, h.value.interval_min, T.intervalMinutes(h.value)], [6, 0, 360]);
  const d = T.validateSource(body({}));                            // default stays daily
  assert.deepStrictEqual([d.value.interval_h, d.value.interval_min], [24, 0]);
});

test('below the minimum, fractions and sub-hour values that are really hours are refused with a reason', () => {
  for (const m of [1, 4, 5.5, 60, 90, -5, 'x']) {
    const v = T.validateSource(body({ interval_min: m }));
    assert.strictEqual(v.ok, false, 'interval_min ' + m);
    assert.strictEqual(v.errors[0].field, 'interval_min');
  }
  assert.strictEqual(T.validateSource(body({ interval_h: 0 })).ok, false);       // hours below 1 are still refused (use interval_min)
  assert.strictEqual(T.validateSource(body({ interval_h: 721 })).ok, false);
});

test('interval_min 0 or blank means "use hours"', () => {
  for (const m of [0, '', null, undefined]) { const v = T.validateSource(body({ interval_min: m, interval_h: 12 })); assert.deepStrictEqual([v.ok, v.value.interval_h, v.value.interval_min], [true, 12, 0]); }
});

test('intervalMinutes: a stored row without the column (before migration 039) is its hours', () => {
  assert.strictEqual(T.intervalMinutes({ interval_h: 24 }), 1440);
  assert.strictEqual(T.intervalMinutes({ interval_h: 1, interval_min: 5 }), 5);
  assert.strictEqual(T.intervalMinutes({ interval_h: 1, interval_min: '5' }), 5);   // ClickHouse may return numbers as strings
});
