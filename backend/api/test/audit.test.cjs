'use strict';
// Durable audit writer (backend/api/src/audit.js): write-ahead spool, replay after a crash, at-least-once delivery, bounded growth, and no failure to the caller when the spool is unusable.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const SRC = path.join(__dirname, '..', 'src');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'audit-test-'));
const req = (n) => ({ id: 'req-' + n, user: { name: 'analyst', role: 'analyst' }, ip: '10.0.0.1' });

// load a fresh copy of audit.js with a controllable stand-in for ClickHouse
function load(env, chImpl) {
  for (const k of Object.keys(require.cache)) if (k.startsWith(SRC)) delete require.cache[k];
  const chPath = require.resolve(path.join(SRC, 'ch'));
  const sent = [];
  const fake = { ts: (d) => d.toISOString().replace('T', ' ').replace('Z', ''), fail: false, async insert(t, rows) { if (fake.fail) throw new Error('clickhouse unreachable'); (chImpl || (() => {}))(t, rows); sent.push(...rows); } };
  require.cache[chPath] = { id: chPath, filename: chPath, loaded: true, exports: fake };
  Object.assign(process.env, env);
  const audit = require(path.join(SRC, 'audit'));
  return { audit, fake, sent };
}
const spoolLines = (dir) => { try { return fs.readFileSync(path.join(dir, 'pending.jsonl'), 'utf8').split('\n').filter(Boolean); } catch { return []; } };

test('an entry is on disk before log() returns, and leaves the spool only after ClickHouse accepted it', async () => {
  const dir = tmp(); const { audit, fake, sent } = load({ AUDIT_SPOOL_DIR: dir });
  audit.log(req(1), 'login', 'analyst', 'ok');
  assert.equal(spoolLines(dir).length, 1, 'written before any flush');
  fake.fail = true; await audit.flush();
  assert.equal(spoolLines(dir).length, 1, 'a failed flush keeps it');
  assert.equal(audit.stats().flush_failures, 1);
  fake.fail = false; await audit.flush();
  assert.equal(sent.length, 1); assert.equal(sent[0].action, 'login');
  assert.equal(spoolLines(dir).length, 0, 'accepted: removed from the spool');
  audit._close();
});

test('entries logged while a flush is in progress are neither lost nor sent twice', async () => {
  const dir = tmp(); let late = false;
  const { audit, sent } = load({ AUDIT_SPOOL_DIR: dir }, () => { if (!late) { late = true; audit.log(req(2), 'second', 'x'); } });
  audit.log(req(1), 'first', 'x');
  await audit.flush(); await audit.flush();
  assert.deepEqual(sent.map((r) => r.action), ['first', 'second']);
  assert.equal(spoolLines(dir).length, 0);
  audit._close();
});

test('a kill -9 while ClickHouse is down loses nothing: the next start replays the spool', () => {
  const dir = tmp(); const out = path.join(dir, 'out.json');
  const env = { ...process.env, AUDIT_SPOOL_DIR: dir };
  const a = spawnSync(process.execPath, [path.join(__dirname, 'audit_child.cjs'), 'down-then-kill'], { env });
  assert.equal(a.signal, 'SIGKILL', 'the first process really was killed');
  assert.equal(spoolLines(dir).length, 3, 'all three entries survived on disk');
  const b = spawnSync(process.execPath, [path.join(__dirname, 'audit_child.cjs'), 'recover', out], { env });
  assert.equal(b.status, 0, String(b.stderr));
  const r = JSON.parse(fs.readFileSync(out, 'utf8'));
  assert.deepEqual(r.sent.map((x) => x.resource), ['al-1', 'al-2', 'al-3']);
  assert.ok(r.sent.every((x) => x.user === 'analyst' && x.role === 'analyst' && x.action === 'alert.status' && x.ip === '10.0.0.1'));
  assert.equal(r.stats.recovered, 3);
  assert.equal(spoolLines(dir).length, 0, 'sent: the spool is empty again');
});

test('a torn last line (died mid-write) is skipped and counted; the good entries are kept', async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'pending.jsonl'), JSON.stringify({ ts: '2026-11-27 10:00:00.000', request_id: 'r', user: 'u', role: 'analyst', action: 'a', resource: 'x', detail: '', ip: '', outcome: 'ok' }) + '\n{"ts":"2026-11-27 10:00:01.000","act');
  const { audit, sent } = load({ AUDIT_SPOOL_DIR: dir });
  assert.equal(audit.stats().recovered, 1); assert.equal(audit.stats().corrupt_lines, 1);
  await audit.flush();
  assert.equal(sent.length, 1);
  audit._close();
});

test('growth is bounded: the oldest entries are dropped and counted, never silently', async () => {
  const dir = tmp(); const { audit, fake, sent } = load({ AUDIT_SPOOL_DIR: dir, AUDIT_SPOOL_MAX: '1000' });
  fake.fail = true;
  for (let i = 0; i < 1200; i++) audit.log(req(i), 'a' + i, 'x');
  const s = audit.stats();
  assert.equal(s.queued, 1000); assert.equal(s.dropped, 200); assert.match(s.last_error, /dropped/);
  assert.ok(spoolLines(dir).length <= 1100, 'the file is bounded too: ' + spoolLines(dir).length);
  fake.fail = false; await audit.flush();
  assert.equal(sent.length, 1000); assert.equal(sent[0].action, 'a200');
  audit._close();
});

test('an unusable spool never breaks the caller: entries stay in memory, the failure is counted, and they are still delivered', async () => {
  const dir = tmp(); const blocker = path.join(dir, 'file'); fs.writeFileSync(blocker, 'x');
  const { audit, sent } = load({ AUDIT_SPOOL_DIR: path.join(blocker, 'sub') });            // a path below a regular file cannot be created
  assert.equal(audit.stats().spool_ok, false); assert.ok(audit.stats().spool_errors >= 1);
  audit.log(req(1), 'x', 'y');
  await audit.flush();
  assert.equal(sent.length, 1);
  audit._close();
});

test('AUDIT_SPOOL_DIR=off keeps the previous in-memory behaviour', async () => {
  const { audit, sent } = load({ AUDIT_SPOOL_DIR: 'off' });
  assert.equal(audit.stats().enabled, false);
  audit.log(req(1), 'x', 'y'); await audit.flush();
  assert.equal(sent.length, 1);
});

test('the row format is unchanged (same columns as before) and long values are cut', async () => {
  const dir = tmp(); const { audit, sent } = load({ AUDIT_SPOOL_DIR: dir });
  audit.log({ body: { username: 'someone' }, ip: '1.2.3.4' }, 'login', 'r'.repeat(500), 'd'.repeat(900), 'denied');
  await audit.flush();
  assert.deepEqual(Object.keys(sent[0]).sort(), ['action', 'detail', 'ip', 'outcome', 'request_id', 'resource', 'role', 'ts', 'user']);
  assert.equal(sent[0].user, 'someone'); assert.equal(sent[0].resource.length, 300); assert.equal(sent[0].detail.length, 500); assert.equal(sent[0].outcome, 'denied');
  audit._close();
});
