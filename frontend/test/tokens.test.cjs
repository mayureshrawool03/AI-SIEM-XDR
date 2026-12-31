'use strict';
// Enrollment token logic (public/tokens.js).
const test = require('node:test');
const assert = require('node:assert');
const path = require('path');
const load = () => import(path.join(__dirname, '..', 'public', 'tokens.js'));

test('form: limits, defaults and what is sent', async () => {
  const T = await load();
  for (const devices of ['0', '101', '2.5', '-1', 'ten', '']) assert.ok(T.tokenRequest({ devices, hours: '24' }).error, devices);
  assert.ok(T.tokenRequest({ devices: '1', hours: '48' }).error);
  assert.deepStrictEqual(T.tokenRequest({ kind: 'agent', label: ' a ', scope: 'x', devices: '25', hours: '8' }).body, { kind: 'agent', label: 'a', scope: '', max_uses: 25, ttl_hours: 8 });
});
test('a token for several devices is reviewed first; one for a single device is not', async () => {
  const T = await load();
  assert.strictEqual(T.reviewText({ max_uses: 1, ttl_hours: 24 }), null);
  assert.match(T.reviewText({ max_uses: 25, ttl_hours: 8 }), /up to 25 devices register, for 8 hours.*Anyone who gets it/);
});
test('list wording: uses, devices and what cancelling does', async () => {
  const T = await load();
  assert.strictEqual(T.usedText({ uses: 3, max_uses: 25 }), '3 of 25');
  assert.strictEqual(T.devicesText({ uses: 6, devices: ['a', 'b', 'c', 'd', 'e', 'f'].map((h) => ({ hostname: h })) }), 'a, b, c, d and 2 more');
  assert.match(T.cancelText({ uses: 3 }), /3 devices already registered with it keep working/); assert.match(T.cancelText({ uses: 1 }), /device already registered with it keeps working/); assert.match(T.cancelText({ uses: 0 }), /No device has used it/);
});
test('an old API is named instead of a bare "not found"', async () => {
  const T = await load();
  assert.match(T.listError({ status: 404, message: 'not found' }), /deploy the new API image/);
  assert.strictEqual(T.listError({ status: 503, message: 'deploy the new ingest image' }), 'deploy the new ingest image');
});
