'use strict';
const test = require('node:test'); const assert = require('node:assert'); const path = require('path');
const load = () => import(path.join(__dirname, '..', 'public', 'hostoverview.js'));

test('uptime is formatted, and a missing value is not zero', async () => {
  const H = await load();
  assert.deepStrictEqual([H.uptime(0), H.uptime(75), H.uptime(3700), H.uptime(90000), H.uptime(null), H.uptime(undefined), H.uptime('x')], ['0 s', '1 min', '1 h 1 min', '1 d 1 h', null, null, null]);
});
test('check-in label never calls an unknown agent connected', async () => {
  const H = await load();
  assert.deepStrictEqual([H.checkIn(null).label, H.checkIn(3).label, H.checkIn(16).label], ['No heartbeat recorded', 'Checking in', 'Not checking in']);
});
test('summary says "no problems" only when every check could be made', async () => {
  const H = await load();
  assert.strictEqual(H.issueSummary({ items: [], complete: true }).tone, 'ok');
  assert.match(H.issueSummary({ items: [], complete: true }).text, /does not prove/);
  const partial = H.issueSummary({ items: [], complete: false });
  assert.deepStrictEqual([partial.tone, /^Cannot confirm/.test(partial.text)], ['warn', true]);
  assert.strictEqual(H.issueSummary({ items: [{ severity: 'error' }, { severity: 'info' }], complete: false }).tone, 'err');
  assert.strictEqual(H.issueSummary(null).tone, 'warn');
});
const full = { version: '1.3.0', metrics: { state: 'reported', errors: {}, cpu: { percent: 15.8, window_s: 60, cores: 8, load1: 3, load5: 3.5, load15: 3.9 }, memory: { total_bytes: 8589934592, used_bytes: 6442450944 },
  disk: { path: '/', total_bytes: 1000, used_bytes: 750, free_bytes: 250 }, network: { tx_bytes: 2048, tx_bytes_per_s: 1536, window_s: 60, rx_unavailable: 'why', interfaces: ['en0'] } } };
test('resource cards show the reported readings', async () => {
  const H = await load();
  const c = Object.fromEntries(H.resourceCards(full, 'ok').map((x) => [x.id, x]));
  assert.deepStrictEqual([c.cpu.value, c.memory.value, c.memory.lines[0], c.disk.value, c.network.value], ['15.8%', '75%', '6.0 GiB used of 8.0 GiB', '75%', '↑ 1.5 KiB/s']);
  assert.ok(c.network.lines.some((l) => l === 'Received: not reported. why'));
  assert.ok(!/↓|0 B/.test(c.network.value + c.network.lines.join(' ')), 'an unavailable received figure is never shown as zero');
});
test('without readings every card says so, with the reason, and shows no number', async () => {
  const H = await load();
  for (const [report, state, want] of [[null, 'not_installed', /migration 022/], [null, 'none', /No heartbeat details/], [{ metrics: { state: 'column_missing' } }, 'ok', /migration 023/],
    [{ version: '1.1.0', metrics: { state: 'not_sent' } }, 'ok', /agent 1\.1\.0.*1\.3\.0/], [{ metrics: { state: 'disabled' } }, 'ok', /turned off/]]) {
    assert.match(H.resourceNotice(report, state), want);
    assert.deepStrictEqual(H.resourceCards(report, state).map((c) => [c.value, c.percent]), Array(4).fill([null, null]));
  }
});
test('one unreadable figure carries the agent’s reason; a real zero is a value', async () => {
  const H = await load();
  const c = H.resourceCards({ metrics: { state: 'reported', errors: { memory: 'ValueError: x' }, cpu: { percent: 0 }, memory: null, disk: null, network: null } }, 'ok');
  assert.deepStrictEqual([c[0].value, c[1].value], ['0%', null]);
  assert.match(c[1].why, /ValueError: x/);
});
