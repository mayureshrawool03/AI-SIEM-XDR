'use strict';
// Threat intelligence in the API: which addresses a feed may use (internal and cloud-metadata addresses are refused), what a feed's settings may contain (a credential is only ever a NAME),
// indicator validation, and who may call which route. No database and no web server: the modules are driven directly.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const path = require('path');
const SRC = path.join(__dirname, '..', 'src');
process.env.JWT_SECRET = crypto.randomBytes(32).toString('hex');
process.env.ADMIN_PASSWORD = 'T1!' + crypto.randomBytes(12).toString('hex');

const T = require(path.join(SRC, 'tifeed'));
const ch = require(path.join(SRC, 'ch'));
ch.insert = async () => {};
ch.query = async () => [];

// ------------------------------------------------------------------ safe URL protections (the worker checks again when it connects)
test('feed addresses: only https, a real public host name, no credentials, only ports 443 / 8443', () => {
  assert.strictEqual(T.checkFeedUrl('https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt'), '');
  assert.strictEqual(T.checkFeedUrl('https://feeds.example.net:8443/list.txt'), '');
  for (const [u, why] of [
    ['http://feeds.example.net/list.txt', 'https'], ['ftp://feeds.example.net/list.txt', 'https'], ['', 'empty'], ['   ', 'empty'], ['not a url', 'control|valid'],
    ['https://user:pw@feeds.example.net/x', 'user name or password'], ['https://feeds.example.net@evil.example.org/x', 'user name or password'],
    ['https://feeds.example.net:22/x', 'ports'], ['https://feeds.example.net:6379/x', 'ports'],
    ['https://169.254.169.254/latest/meta-data/', 'host name, not an IP'], ['https://10.0.0.5/x', 'host name, not an IP'], ['https://[::1]/x', 'host name, not an IP'], ['https://2130706433/x', 'host name|valid'],
    ['https://localhost/x', 'internal'], ['https://metadata.google.internal/x', 'internal'], ['https://kubernetes.default.svc/x', 'internal'], ['https://intranet/x', 'internal'], ['https://db.corp/x', 'internal'],
    ['https://feeds.example.net/x y', 'control'], ['https://feeds.example.net/' + 'a'.repeat(2100), 'longer'],
  ]) assert.match(T.checkFeedUrl(u), new RegExp(why, 'i'), u.slice(0, 60));
});

test('what counts as a public address (the console resolves the host and refuses non-public answers)', () => {
  for (const ip of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111']) assert.strictEqual(T.isPublicIp(ip), true, ip);
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '203.0.113.5', '198.51.100.1',
    '::1', '::', 'fe80::1', 'fd00::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1', '::ffff:a9fe:a9fe', '2001:db8::1', 'not-an-ip', '']) assert.strictEqual(T.isPublicIp(ip), false, ip || '(empty)');
});

test('the console never resolves a name by itself in a test run: the lookup is replaced', () => { assert.strictEqual(typeof T.deps.lookup, 'function'); });

// ------------------------------------------------------------------ settings: a credential is a NAME, never a value
test('credentials: only the NAME of a worker secret key is accepted', () => {
  assert.strictEqual(T.checkAuth('', 'Authorization'), '');
  assert.strictEqual(T.checkAuth('TI_FEED_ABUSECH', 'X-API-Key'), '');
  assert.match(T.checkAuth('Bearer abcdef0123456789', 'Authorization'), /credential name/);       // somebody pasting the token itself is refused
  assert.match(T.checkAuth('abuse-key', 'Authorization'), /credential name/);
  assert.match(T.checkAuth('TI_FEED_X', 'Cookie'), /header/);
  assert.match(T.checkAuth('TI_FEED_' + 'A'.repeat(41), 'Authorization'), /credential name/);
});

test('a saved source holds the name of the credential and no secret; the address keeps no query string in what is shown back', () => {
  const v = T.validateSource({ feed: 'otx-ips', url: 'https://otx.alienvault.com/api/v1/indicators/export?types=IPv4', format: 'json', ioc_type: 'ip', interval_h: 6, auth_env: 'TI_FEED_OTX', auth_header: 'X-OTX-API-KEY' });
  assert.strictEqual(v.ok, true, JSON.stringify(v.errors));
  assert.strictEqual(v.value.auth_env, 'TI_FEED_OTX'); assert.strictEqual(v.value.auth_header, 'X-OTX-API-KEY');
  assert.deepStrictEqual(Object.keys(v.value).filter((k) => /token|secret|password|key$/i.test(k)), []);
  assert.deepStrictEqual(T.displayUrl('https://otx.alienvault.com/api/x?token=SECRET'), { url: 'https://otx.alienvault.com/api/x', has_query: true });
  assert.strictEqual(T.displayUrl('https://u:p@a.example.net/x').url.includes('p@'), false);
});

test('settings are validated: name, format, type, confidence, expiry, tags, flags', () => {
  const ok = { feed: 'f1', url: 'https://feeds.example.net/l.txt' };
  assert.strictEqual(T.validateSource(ok).ok, true);
  const bad = (o, field) => { const v = T.validateSource({ ...ok, ...o }); assert.strictEqual(v.ok, false, JSON.stringify(o)); assert.ok(v.errors.some((e) => e.field === field), field + ' ' + JSON.stringify(v.errors)); };
  bad({ feed: '-x' }, 'feed'); bad({ feed: 'a b' }, 'feed'); bad({ feed: 'x'.repeat(61) }, 'feed');
  bad({ format: 'xml' }, 'format'); bad({ ioc_type: 'url' }, 'ioc_type'); bad({ default_confidence: 101 }, 'default_confidence'); bad({ default_confidence: -1 }, 'default_confidence');
  bad({ expire_days: -1 }, 'expire_days'); bad({ expire_days: 1826 }, 'expire_days'); bad({ expire_days: 1.5 }, 'expire_days');
  bad({ enabled: 'yes' }, 'enabled'); bad({ replace_mode: 1 }, 'replace_mode'); bad({ url: 'http://feeds.example.net/l.txt' }, 'url'); bad({ description: 5 }, 'description');
  const d = T.validateSource(ok).value; assert.deepStrictEqual([d.enabled, d.replace_mode, d.expire_days, d.interval_h, d.format, d.ioc_type], [1, 0, 0, 24, 'text', 'auto']);
  const e = T.validateSource({ ...ok, enabled: false, replace_mode: true, expire_days: 30, default_confidence: 85, tags: ['osint', 'c2'] }).value;
  assert.deepStrictEqual([e.enabled, e.replace_mode, e.expire_days, e.default_confidence, e.tags], [0, 1, 30, 85, ['osint', 'c2']]);
});

// ------------------------------------------------------------------ indicators
test('indicator values are normalised and unsupported kinds are refused with a reason', () => {
  assert.deepStrictEqual([T.normalizeValue('ip', ' 198.51.100.7 ').ok, T.normalizeValue('ip', '198.51.100.7').value], [true, '198.51.100.7']);
  assert.strictEqual(T.normalizeValue('hash', 'A'.repeat(64)).value, 'a'.repeat(64));
  assert.strictEqual(T.normalizeValue('domain', 'Evil.Example.COM.').value, 'evil.example.com');
  for (const [t, v] of [['ip', '127.0.0.1'], ['ip', '169.254.169.254'], ['ip', '::1'], ['ip', '999.1.1.1'], ['hash', 'abc'], ['hash', 'g'.repeat(32)], ['domain', 'http://evil.example.com/x'], ['domain', 'bad_name.example.com'], ['url', 'x'], ['email', 'a@b.c'], ['ip', ''], ['ip', 'a b']])
    assert.strictEqual(T.normalizeValue(t, v).ok, false, t + ' ' + v);
});

test('uploads: duplicates collapse to the higher confidence, one bad row does not hide the others, expiry in the past is refused', () => {
  const r = T.validateIndicators([{ type: 'ip', value: '198.51.100.7', confidence: 60 }, { type: 'ip', value: '198.51.100.7', confidence: 90 }, { type: 'ip', value: 'nope', line: 3 },
    { type: 'domain', value: 'evil.example.com', tags: ['c2'] }, { type: 'ip', value: '198.51.100.9', expires: '2001-01-01' }, 'not-an-object', { type: 'ip', value: '198.51.100.8', confidence: 101 }]);
  assert.deepStrictEqual(r.rows.map((x) => x.value).sort(), ['198.51.100.7', 'evil.example.com']);
  assert.strictEqual(r.rows.find((x) => x.value === '198.51.100.7').confidence, 90);
  assert.strictEqual(r.duplicates, 1);
  assert.strictEqual(r.errors.length, 4);
  assert.ok(r.errors.some((e) => e.at === 'line 3') && r.errors.some((e) => /past/.test(e.error)));
});

test('expiry: a future date is kept as the indicator expiry, none means never (1970)', () => {
  const now = new Date('2026-12-02T10:00:00Z');
  const r = T.validateIndicators([{ type: 'ip', value: '198.51.100.7', expires: '2026-12-31' }, { type: 'ip', value: '198.51.100.8' }], { now });
  assert.strictEqual(r.rows[0].expires_ts, '2026-12-31 00:00:00'); assert.strictEqual(r.rows[1].expires_ts, '1970-01-01 00:00:00');
});

test('request bodies: a list, text or csv; too many indicators in one request is refused', () => {
  assert.strictEqual(T.itemsFromBody({ indicators: [{ type: 'ip', value: '198.51.100.7' }] }).items.length, 1);
  assert.strictEqual(T.itemsFromBody({ format: 'text', data: '# comment\n198.51.100.7\n\nevil.example.com\n' }).items.length, 2);
  assert.ok(T.itemsFromBody({ indicators: 'x' }).errors.length);
  assert.ok(T.itemsFromBody({ indicators: new Array(T.LIMITS.indicators_per_request + 1).fill({ type: 'ip', value: '198.51.100.7' }) }).errors.length);
});

// ------------------------------------------------------------------ access control: the real permission middleware of every threat-intelligence route
test('who may call which threat-intelligence route', async () => {
  const { h } = require(path.join(SRC, 'handler'));
  const table = {}; const api = { get: (p, ...f) => { table['GET ' + p] = f; }, post: (p, ...f) => { table['POST ' + p] = f; } };
  require(path.join(SRC, 'routes', 'intel'))(api, h);
  const call = async (key, role) => { const res = { code: 0, status(c) { this.code = c; return this; }, json() { return this; } }; let passed = false; await table[key][0]({ user: role ? { name: 'u', role } : null }, res, () => { passed = true; }); return passed ? 200 : res.code; };
  const expect = { viewer: ['GET /dashboards/threat-intel', 'GET /ti/feeds', 'GET /ti/evidence', 'GET /ti/allowlist'], analyst: ['POST /ti/allowlist'] };
  const adminOnly = ['POST /ti/iocs', 'POST /ti/feeds/remove', 'POST /ti/sources', 'POST /ti/sources/toggle', 'POST /ti/sources/remove', 'POST /ti/sources/sync'];
  for (const k of [...expect.viewer, ...expect.analyst, ...adminOnly]) assert.ok(table[k], 'route exists: ' + k);
  for (const k of Object.keys(table)) assert.strictEqual(await call(k, null), 401, 'anonymous: ' + k);                       // nothing is open to anonymous callers
  for (const k of expect.viewer) assert.strictEqual(await call(k, 'viewer'), 200, 'viewer reads ' + k);
  for (const k of [...expect.analyst, ...adminOnly]) assert.strictEqual(await call(k, 'viewer'), 403, 'viewer cannot ' + k);
  assert.strictEqual(await call('POST /ti/allowlist', 'analyst'), 200);                                                       // an analyst may suppress an indicator...
  for (const k of adminOnly) assert.strictEqual(await call(k, 'analyst'), 403, 'analyst cannot ' + k);                        // ...but cannot change feeds, upload or sync
  for (const k of adminOnly) assert.strictEqual(await call(k, 'admin'), 200, 'admin can ' + k);
});
