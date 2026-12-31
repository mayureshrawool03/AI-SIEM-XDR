'use strict';
// The refresh-interval choice in the threat-feed settings form (public/ti.js): 5 minutes is offered, is sent as interval_min, and a saved value is shown back.
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const load = () => import(path.join(__dirname, '..', 'public', 'ti.js'));

test('"Every 5 minutes" is the first option and every old option is still there', async () => {
  const T = await load();
  assert.deepStrictEqual(T.INTERVAL_OPTIONS[0], ['5m', 'Every 5 minutes']);
  assert.deepStrictEqual(T.INTERVAL_OPTIONS.slice(1).map(([v]) => v), [1, 6, 12, 24, 48, 168, 720]);
});

test('choosing 5 minutes sends interval_min and no interval_h; hours still send interval_h', async () => {
  const T = await load();
  const m = T.sourceBody({ feed: 'Feodo-Tracker-recommended-IPs', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt', interval_h: '5m' });
  assert.strictEqual(m.interval_min, 5); assert.strictEqual('interval_h' in m, false);
  const h = T.sourceBody({ feed: 'x', url: 'https://e.example/x', interval_h: '6' });
  assert.strictEqual(h.interval_h, 6); assert.strictEqual('interval_min' in h, false);
  assert.strictEqual(T.sourceBody({ feed: 'x', url: 'https://e.example/x' }).interval_h, 24);
});

test('the saved interval is shown back and re-selected on edit', async () => {
  const T = await load();
  assert.strictEqual(T.intervalValue(1, 5), '5m');
  assert.strictEqual(T.intervalValue(6, 0), '6');
  assert.strictEqual(T.intervalLabel(1, 5), 'Every 5 minutes');
  assert.strictEqual(T.intervalLabel(24, 0), 'Daily');
  assert.strictEqual(T.intervalLabel(1, 0), 'Every hour');                      // a 1-hour feed is not mistaken for a 5-minute one
});

test('an interval set through the API that the form does not list is kept, not silently changed', async () => {
  const T = await load();
  assert.strictEqual(T.intervalLabel(1, 15), 'Every 15 min');
  const c = T.intervalChoices(1, 15); assert.deepStrictEqual(c[c.length - 1], ['15m', 'Every 15 min']);
  assert.strictEqual(T.sourceBody({ feed: 'x', url: 'https://e.example/x', interval_h: '15m' }).interval_min, 15);
  assert.strictEqual(T.intervalChoices(24, 0).length, T.INTERVAL_OPTIONS.length);
});
