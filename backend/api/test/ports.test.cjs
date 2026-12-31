'use strict';
const test = require('node:test');
const assert = require('node:assert');
const PI = require('../src/portinfo');
const ports = require('../src/routes/ports').helpers;

const row = (o) => ({ asset_id: 'a1', proto: 'tcp', ip: '0.0.0.0', port: 2181, pid: 0, process: '', ts: '2026-11-28 10:00:00.000', ...o });

test('ports from the reference screenshot: a registry hint names the usual service but is never shown as the process', () => {
  for (const [port, text] of [[2181, /ZooKeeper/], [5022, /SQL Server/], [9308, /kafka_exporter/], [10050, /Zabbix agent/], [33060, /MySQL X Protocol/]]) {
    const id = PI.identify(row({ port }));
    assert.equal(id.state, 'registry_hint', port); assert.match(id.name, text); assert.match(id.name, /\(hint\)$/); assert.equal(id.process, '');
    assert.match(id.hint.text, /hint from the port number only/); assert.ok(id.next_steps.length >= 2);
  }
  assert.match(PI.identify(row({ port: 10050 })).hint.basis, /IANA/); assert.match(PI.identify(row({ port: 2181 })).hint.basis, /not a registration/);
});

test('ports with no registry entry are "Unidentified service" with evidence and steps, and nothing is invented', () => {
  for (const port of [6606, 43633, 44891]) {
    const id = PI.identify(row({ port }));
    assert.equal(id.state, 'unidentified'); assert.equal(id.name, 'Unidentified service'); assert.equal(id.hint, null);
    assert.ok(id.evidence.some((e) => /did not map this socket to a process/.test(e))); assert.ok(id.next_steps.some((s) => /ss -tlpn 'sport = :/.test(s) && s.includes(String(port))));
  }
  assert.ok(PI.identify(row({ port: 43633 })).evidence.some((e) => /dynamic port range/.test(e))); assert.ok(!PI.identify(row({ port: 6606 })).evidence.some((e) => /dynamic port range/.test(e)));
  assert.ok(PI.identify(row({ port: 6606, proto: 'udp' })).next_steps[0].includes('ulpn'));
});

test('a process the agent mapped is evidence and wins over the registry hint', () => {
  const id = PI.identify(row({ port: 2181, process: 'java', pid: 812 }));
  assert.equal(id.state, 'process'); assert.equal(id.name, 'java'); assert.match(id.evidence.join(' '), /mapped the socket to process java \(pid 812\)/); assert.match(id.hint.name, /ZooKeeper/); assert.deepStrictEqual(id.next_steps, []);
});

test('protocol matters: a UDP-only registry entry does not describe a TCP listener, and TCP 6 variants match', () => {
  assert.equal(PI.identify(row({ port: 123, proto: 'tcp' })).state, 'unidentified'); assert.equal(PI.identify(row({ port: 123, proto: 'udp6' })).state, 'registry_hint');
  assert.equal(PI.identify(row({ port: 2181, proto: 'udp' })).state, 'unidentified');
});

test('bind addresses are distinguished and no wildcard is called internet-reachable', () => {
  assert.equal(PI.bindOf('127.0.0.1').kind, 'loopback'); assert.equal(PI.bindOf('::1').kind, 'loopback'); assert.equal(PI.bindOf('0.0.0.0').kind, 'wildcard_ipv4'); assert.equal(PI.bindOf('::').kind, 'wildcard_ipv6');
  assert.equal(PI.bindOf('10.1.2.3').kind, 'interface'); assert.equal(PI.bindOf('*').kind, 'wildcard_ipv4');
  for (const ip of ['0.0.0.0', '::', '10.1.2.3']) assert.doesNotMatch(PI.bindOf(ip).text, /is reachable from the internet|internet-facing/);
  assert.match(PI.bindOf('0.0.0.0').text, /not shown to be reachable from the internet/); assert.match(PI.bindOf('::').text, /also accepts IPv4/);
  assert.equal(PI.legacyExposure('loopback'), 'localhost'); assert.equal(PI.legacyExposure('wildcard_ipv6'), 'all-interfaces'); assert.equal(PI.legacyExposure('interface'), 'interface');
});

test('only a LISTEN socket without a peer is a local open port; a remote connection is not; UDP is "bound", not "listening"', () => {
  assert.equal(PI.socketState({ proto: 'tcp', state: 'LISTEN' }).kind, 'listening');
  const udp = PI.socketState({ proto: 'udp6', state: 'LISTEN' }); assert.equal(udp.kind, 'udp_bound'); assert.match(udp.label, /UDP has no listen state/); assert.ok(udp.local_listener);
  for (const state of ['ESTABLISHED', 'TIME_WAIT', 'SYN_SENT']) { const c = PI.socketState({ proto: 'tcp', state, remote_ip: '203.0.113.9', remote_port: 443 }); assert.equal(c.kind, 'connection'); assert.equal(c.local_listener, false); }
  const odd = PI.socketState({ proto: 'tcp', state: 'LISTEN', remote_ip: '203.0.113.9', remote_port: 443 }); assert.equal(odd.kind, 'inconsistent'); assert.equal(odd.local_listener, false);
});

test('duplicates collapse: the same socket twice is one row; a dual-stack pair of one program is one listener; different programs stay apart', () => {
  const same = PI.dedupe([row({ pid: 5, process: 'java' }), row({ pid: 5, process: 'java', ts: '2026-11-28 10:05:00.000' }), row({ pid: 6, process: 'java' })]);
  assert.equal(same.length, 1); assert.deepStrictEqual(same[0].pids.sort(), [5, 6]); assert.equal(same[0].ts, '2026-11-28 10:05:00.000');
  const dual = PI.consolidate([row({ proto: 'tcp', ip: '0.0.0.0', pid: 9, process: 'nginx', port: 80 }), row({ proto: 'tcp6', ip: '::', pid: 9, process: 'nginx', port: 80 })]);
  assert.equal(dual.length, 1); assert.equal(dual[0].dual_stack, true); assert.deepStrictEqual(dual[0].binds, ['0.0.0.0', '::']);
  assert.equal(PI.consolidate([row({ proto: 'tcp', ip: '0.0.0.0', pid: 9, process: 'nginx', port: 80 }), row({ proto: 'tcp6', ip: '::', pid: 11, process: 'haproxy', port: 80 })]).length, 2);
  assert.equal(PI.consolidate([row({ proto: 'tcp', ip: '0.0.0.0', port: 53 }), row({ proto: 'udp', ip: '0.0.0.0', port: 53 })]).length, 2);          // tcp and udp are different listeners
  assert.equal(PI.consolidate([row({ ip: '127.0.0.1' }), row({ ip: '0.0.0.0' })]).length, 2);
  assert.equal(PI.consolidate([row({ asset_id: 'a1' }), row({ asset_id: 'a2' })]).length, 2);
});

test('snapshot freshness: an old snapshot says the port may no longer be open', () => {
  const now = Date.parse('2026-11-28T12:00:00Z');
  assert.equal(PI.freshness('2026-11-28 11:55:00.000', now).state, 'fresh'); const st = PI.freshness('2026-11-28 09:00:00.000', now); assert.equal(st.state, 'stale'); assert.match(st.text, /180 min old.*may no longer be open/);
  assert.equal(PI.freshness('', now).state, 'unknown');
});

test('policy stays separate from identity and names the rule behind each verdict', () => {
  const approved = [{ asset_id: '*', proto: 'tcp', port: 2181, created_by: 'admin', reason: 'zk' }];
  let a = ports.assess(row({ port: 2181 }), approved); assert.equal(a.verdict, 'approved'); assert.match(a.policy.rule, /Approved-port policy entry for all hosts.*admin/); assert.equal(a.identity.state, 'registry_hint');
  a = ports.assess(row({ port: 2181 }), []); assert.equal(a.verdict, 'unknown'); assert.match(a.policy.rule, /policy has no opinion.*not a finding about the listener/); assert.match(a.recommendation, /approve it|Verify the owner/);
  a = ports.assess(row({ port: 6606 }), []); assert.equal(a.verdict, 'unknown'); assert.match(a.recommendation, /Identify the owner first/); assert.equal(a.service, 'Unidentified service');
  a = ports.assess(row({ port: 6379 }), []); assert.equal(a.verdict, 'risky'); assert.match(a.policy.rule, /rated "avoid".*bound beyond loopback/);
  a = ports.assess(row({ port: 6379, ip: '127.0.0.1' }), []); assert.equal(a.verdict, 'local'); assert.match(a.policy.rule, /Loopback rule/);
  assert.equal(ports.assess(row({ port: 6606, ip: '127.0.0.1' }), []).verdict, 'local');
});
