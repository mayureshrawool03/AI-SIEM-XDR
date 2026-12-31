'use strict';
// Process pages (public/proctree.js, processpage.js, the link on the event page): row order, honest link wording, request building, and that everything is wired. Pure logic plus source checks.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const pub = (f) => fs.readFileSync(path.join(__dirname, '..', 'public', f), 'utf8');
const load = () => import('../public/proctree.js');
const nd = (name, extra = {}) => ({ id: 'e-' + name, pid: 1, name, connections: { total: 0, rows: [] }, ...extra });

test('rows are drawn root first, then the process, then descendants depth first, each one level deeper', async () => {
  const X = await load();
  const d = { ancestors: [nd('sshd', { link: { confidence: 'matched', gap_s: 5 } }), nd('bash', { link: { confidence: 'ambiguous', gap_s: 9 } })], focus: nd('curl'), ancestors_stop: { confidence: 'unseen' },
    tree: [nd('sh', { link: { confidence: 'matched' }, children: [nd('id', { link: { confidence: 'matched' }, children: [] })] }), nd('wget', { link: { confidence: 'conflict' }, children: [] })] };
  const rows = X.flatten(d);
  assert.deepStrictEqual(rows.map((r) => [r.node.name, r.role, r.depth]), [['sshd', 'ancestor', 0], ['bash', 'ancestor', 1], ['curl', 'focus', 2], ['sh', 'child', 3], ['id', 'child', 4], ['wget', 'child', 3]]);
  assert.strictEqual(X.indent(100), 12 * 18, 'a very deep tree is not pushed off screen');
  assert.deepStrictEqual(rows.map((r) => r.link && r.link.confidence), ['unseen', 'matched', 'ambiguous', 'matched', 'matched', 'conflict'],
    'every row says how it was tied to the row above: sshd to nothing seen, bash to sshd (the API stored that on sshd), curl to bash (stored on bash)');
  assert.strictEqual(rows[1].link.gap_s, 5); assert.strictEqual(rows[2].link.gap_s, 9);
  const alone = X.flatten({ ancestors: [], focus: nd('x'), tree: [], ancestors_stop: { confidence: 'conflict' } });
  assert.deepStrictEqual(alone.map((r) => [r.role, r.link.confidence]), [['focus', 'conflict']], 'a process with no ancestors shows why the walk stopped');
  assert.strictEqual(X.flatten({ ancestors: [], focus: nd('x'), tree: [] })[0].link, null, 'no stop reason, no badge');
});

test('a link is never shown as stronger than the API said, and an unknown word is not shown as matched', async () => {
  const X = await load();
  assert.strictEqual(X.label('ambiguous')[1], 'b-warn'); assert.strictEqual(X.label('conflict')[1], 'b-critical'); assert.match(X.label('matched')[2], /inference/);
  assert.deepStrictEqual([X.label('weird')[0], X.label('weird')[1]], ['weird', 'b-muted']); assert.strictEqual(X.label('constructor')[0], 'constructor', 'a prototype key is not a link state'); assert.strictEqual(X.label(undefined)[0], 'unknown');
});

test('answers that are not trees are recognised as an old API', async () => {
  const X = await load();
  for (const bad of [null, undefined, {}, { focus: {} }, { focus: {}, tree: [] }, 'x']) assert.strictEqual(X.isOldTree(bad), true);
  assert.strictEqual(X.isOldTree({ focus: {}, tree: [], ancestors: [] }), false);
});

test('labels: commands are cut, gaps are worded, connections never show a protocol nobody reported', async () => {
  const X = await load();
  assert.strictEqual(X.cmdText({ cmdline: 'a   b\nc' }), 'a b c'); assert.strictEqual(X.cmdText({ cmdline: 'x'.repeat(500) }).length, 160); assert.strictEqual(X.cmdText({ exe: '/bin/ls' }), '/bin/ls'); assert.strictEqual(X.cmdText({}), '');
  assert.deepStrictEqual([0, 30, 300, 20000, null].map(X.gapText), ['started with its parent', '30 s after its parent', '5 min after its parent', '6 h after its parent', '']);
  assert.strictEqual(X.connText({ direction: 'outbound', dst_ip: '198.51.100.4', dst_port: 80, proto: '' }), 'outbound → 198.51.100.4:80');
  assert.strictEqual(X.connText({ direction: 'outbound', dst_ip: '2001:db8::1', dst_port: 443, proto: 'tcp' }), 'outbound → [2001:db8::1]:443 tcp');
  assert.strictEqual(X.connSummary({ connections: { total: 30, rows: new Array(20) } }), '30 connections (20 shown)'); assert.strictEqual(X.connSummary({ connections: { total: 1, rows: [1] } }), '1 connection'); assert.strictEqual(X.connSummary({}), '');
});

test('links and requests are encoded and only carry known values', async () => {
  const X = await load();
  assert.strictEqual(X.treeHref('a b&c', 'e/1'), '#/process?asset=a%20b%26c&id=e%2F1');
  assert.deepStrictEqual(X.listQuery({ range: 'bogus', asset: ' h1 ', user: '', q: 'curl', severity: 'x', evil: 1 }), { range: '24h', asset: 'h1', q: 'curl' });
  assert.deepStrictEqual(X.listQuery({ range: '7d', severity: 'flagged' }), { range: '7d', severity: 'flagged' });
  assert.deepStrictEqual(X.listQuery({ from: '2026-11-17T00:00:00Z', to: 'garbage' }), { range: '24h', from: '2026-11-17T00:00:00Z' }, 'only a real date is sent');
});

test('the pages are wired: routes, menu entry, the link on the event page, no HTML injection, no writes', () => {
  const app = pub('app.js'), page = pub('processpage.js');
  assert.match(app, /processes: \(f\) => processesPage\(f, PROC_UI\), process: \(f\) => processTreePage\(f, PROC_UI\)/); assert.match(app, /\['processes', 'Processes'\]/); assert.match(app, /process: 'Process tree'/);
  assert.match(app, /doc\.family === 'process' && doc\.asset_id && \/\^process start \/\.test\(doc\.message \|\| ''\)[^;]*PT\.treeHref/);
  assert.ok(!/innerHTML|insertAdjacentHTML|outerHTML/.test(page), 'text only ever becomes text nodes');
  assert.ok(!/method:\s*'(POST|PUT|DELETE|PATCH)'/.test(page) && !/api\([^)]*,\s*\{/.test(page.replace(/api\('\/process[^)]*\)/g, '')), 'the pages only read');
  assert.match(page, /not proof|never proof/); assert.match(page, /TCP or UDP/);
  assert.match(pub('style.css'), /\.pt-tree/);
});
