'use strict';
// Source-grounded verification of AI-suggested actions (src/verify/docverify.js), run through the REAL retrieve.describe and the real playbooks. No network, no model: pages are stand-in text.
const test = require('node:test');
const assert = require('node:assert');
const V = require('../src/verify/docverify');
const R = require('../src/configcheck/retrieve');
const P = require('../src/configcheck/playbooks');

const NOW = Date.parse('2026-11-30T12:00:00Z'); const at = (d) => new Date(NOW - d * 86400000).toISOString();
const PAGES = {
  kern_fs: 'Documentation for /proc/sys/fs/. protected_hardlinks: When set to “0”, hardlink creation behavior is unrestricted. When set to “1” hardlinks cannot be created by users if they do not already own the source file, or do not have read/write access to it. protected_symlinks: When set to “1” symlinks are permitted to be followed only when outside a sticky world-writable directory, or when the uid of the symlink and follower match. symlink-based time-of-check-time-of-use race. hardlink-based time-of-check-time-of-use race. '.repeat(3),
  ms_smb1: 'Detect, enable, and disable SMBv1, SMBv2, and SMBv3 in Windows and Windows Server 2022 and 2019. Windows doesn\'t install SMBv1 by default. Set-SmbServerConfiguration -EnableSMB1Protocol $false '.repeat(4),
  ms_fw: 'Manage Windows Firewall with the command line. Set profile global defaults. Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True on Windows 11, Windows Server 2025 and Windows Server 2022. '.repeat(4),
  ms_nla: 'Enable Remote Desktop. Network Level Authentication (NLA) adds an extra layer of security. users must authenticate themselves before a remote session is established. Enabling NLA is recommended for most environments, as it ensures only trusted users and devices can connect. '.repeat(3),
  sshd: 'sshd_config. PermitEmptyPasswords When password authentication is allowed, it specifies whether the server allows login to accounts with empty password strings. The default is no. '.repeat(4),
};
const cacheOf = (map) => ({ storage: 'database', records: new Map(Object.entries(map).map(([id, v]) => [R.allowed(require('../src/configcheck/sources.json').sources[id].url), v])) });
const okRec = (id, o = {}) => ({ ok: { body: PAGES[id], title: 'Official title', updated: '2026-10-01', updated_basis: 'page', retrieved_ts: at(1), ...o }, previous_hash: '', last_error: '' });
function setup(platform, checkId, map, os, { fetch = true } = {}) {
  const pb = P.playbook(platform, checkId); const wanted = P.wantedSources(pb);
  const prev = process.env.GUIDANCE_SOURCE_FETCH; process.env.GUIDANCE_SOURCE_FETCH = fetch ? 'true' : 'false';
  const described = R.describe(wanted, cacheOf(map), NOW, [V.hostProduct(os)].filter(Boolean)); if (prev === undefined) delete process.env.GUIDANCE_SOURCE_FETCH; else process.env.GUIDANCE_SOURCE_FETCH = prev;
  return { pb, described, finding: { check_id: checkId, platform, os_family: platform, os } };
}
const lines = [{ ref: 'E1', text: 'Host: dc-01' }, { ref: 'E2', text: 'Observed: 0' }, { ref: 'E3', text: 'Official source: Microsoft Learn, "Detect, enable..."' }];
const step = (text, o = {}) => ({ text, refs: ['E2'], phase: 'apply', ...o });
const run = (s, c, steps, extra = {}) => V.verify({ steps, evidenceLines: lines, finding: s.finding, pb: s.pb, described: s.described, now: NOW, ...c, ...extra }).steps;
const WIN = { name: 'Windows Server 2022 Standard', version: '21H2', verified: true };

test('a valid action on a retrieved official page that names the host\'s Windows version is documentation-supported, with the full citation', () => {
  const s = setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1') }, WIN);
  const [r] = run(s, {}, [step('Disable SMBv1 on the server with Set-SmbServerConfiguration -EnableSMB1Protocol $false (E2).')]);
  assert.strictEqual(r.status, 'supported'); assert.deepStrictEqual(r.reasons, []); assert.strictEqual(r.citations.length, 1);
  const c = r.citations[0];
  assert.deepStrictEqual([c.publisher, /^https:\/\/learn\.microsoft\.com\//.test(c.url), c.retrieved_ts, c.page_updated, c.anchor], ['Microsoft Learn', true, at(1), '2026-10-01', 'Set-SmbServerConfiguration -EnableSMB1Protocol $false']);
  assert.match(c.excerpt, /EnableSMB1Protocol/); assert.strictEqual(c.applicability.state, 'confirmed'); assert.match(c.applicability.text, /windows server 2022/);
  assert.deepStrictEqual(r.host_evidence.map((h) => h.ref), ['E2']); assert.ok(r.checks_before.some((x) => /Confirm the current value on this host/.test(x)), 'what must still be checked is listed');
  assert.match(V.STATUS.supported[1], /does not prove the host has this configuration or that the change is safe/);
});

test('an unsupported claim is Unverified: the step is not the documented action, or contradicts it, or names a different setting', () => {
  const s = setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1') }, WIN);
  const out = run(s, {}, [step('Reboot the server and hope for the best.'), step('Enable SMBv1 on the server.'), step('Disable the print spooler service.'), step('Set-SmbServerConfiguration -EnableSMB1Protocol $true')]);
  assert.deepStrictEqual(out.map((r) => r.status), ['unverified', 'unverified', 'unverified', 'unverified']);
  assert.deepStrictEqual(out.map((r) => r.reasons[0]), ['no_match', 'contradicts', 'no_match', 'no_match']);
  const num = setup('linux', 'LNX-SYS-003', { kern_fs: okRec('kern_fs') }, { name: 'Ubuntu', version: '22.04', verified: true });
  const [wrong] = run(num, {}, [step('Set fs.protected_hardlinks = 0 in /etc/sysctl.d.')]); assert.deepStrictEqual([wrong.status, wrong.reasons[0]], ['unverified', 'contradicts']);
  assert.ok(wrong.citations.length === 0, 'no citation is attached to a step the documentation does not describe');
});

test('a registered setting with no passage that states the recommended value can never be documentation-supported', () => {
  const s = setup('linux', 'LNX-SSH-001', { sshd: okRec('sshd') }, { name: 'Ubuntu', version: '22.04', verified: true });
  const [r] = run(s, {}, [step('Set PermitEmptyPasswords no in /etc/ssh/sshd_config.')]);
  assert.strictEqual(r.status, 'unverified'); assert.ok(r.reasons.includes('no_supporting_passage')); assert.match(V.REASON.no_supporting_passage, /no registered passage states the recommended action/);
});

test('inaccessible sources: not retrieved, retrieval off, unreachable, or the wording is gone are each named and none is "verified"', () => {
  const st = [step('Disable SMBv1 on the server.')];
  const notYet = setup('windows', 'WIN-CFG-001', {}, WIN); assert.deepStrictEqual(run(notYet, {}, st).map((r) => [r.status, r.reasons[0]]), [['unverified', 'not_retrieved']]);
  const off = setup('windows', 'WIN-CFG-001', {}, WIN, { fetch: false }); assert.deepStrictEqual(run(off, {}, st).map((r) => [r.status, r.reasons[0]]), [['unverified', 'fetch_off']]);
  const down = setup('windows', 'WIN-CFG-001', { ms_smb1: { ok: null, previous_hash: '', last_error: 'ETIMEDOUT' } }, WIN); assert.deepStrictEqual(run(down, {}, st).map((r) => [r.status, r.reasons[0]]), [['unverified', 'unreachable']]);
  const moved = setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1', { body: 'A page about something else entirely. '.repeat(30) }) }, WIN);
  const [m] = run(moved, {}, st); assert.strictEqual(m.status, 'unverified'); assert.ok(m.reasons.includes('wording_missing')); assert.strictEqual(m.citations.length, 0, 'wording that is gone is never support');
});

test('version mismatch or unclear: Windows pages must name the host\'s version; Linux upstream pages cannot be tied to the host unless a reviewed entry says so', () => {
  const st = [step('Disable SMBv1 on the server.')];
  const other = setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1', { body: PAGES.ms_smb1.replace(/windows server 2022/gi, 'Windows Server 2016') }) }, { name: 'Windows Server 2025', verified: true });
  const [a] = run(other, {}, st); assert.strictEqual(a.status, 'unverified'); assert.ok(a.reasons.includes('version_unclear')); assert.strictEqual(a.citations[0].applicability.state, 'unclear'); assert.match(a.citations[0].applicability.text, /does not name windows server 2025/);
  const none = setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1') }, { name: 'Windows', verified: false }); assert.ok(run(none, {}, st)[0].reasons.includes('version_unclear'));
  const lin = setup('linux', 'LNX-SYS-003', { kern_fs: okRec('kern_fs') }, { name: 'Ubuntu', version: '22.04', verified: true });
  const [b] = run(lin, {}, [step('Set fs.protected_hardlinks = 1 in a file under /etc/sysctl.d/.')]);
  assert.strictEqual(b.status, 'unverified'); assert.deepStrictEqual(b.reasons, ['version_unclear']); assert.ok(b.citations.length === 1, 'the passage is still shown'); assert.match(b.citations[0].applicability.text, /latest upstream release/);
  const [c] = run(lin, {}, [step('Set fs.protected_hardlinks = 1 in a file under /etc/sysctl.d/.')], { reviewedIds: ['LNX-SYS-003'] });
  assert.strictEqual(c.status, 'supported'); assert.match(c.citations[0].applicability.text, /reviewed statement, not read from the page/);
  const mismatch = V.verify({ steps: [step('Disable SMBv1.')], evidenceLines: lines, finding: { ...setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1') }, WIN).finding, os_family: 'linux' }, pb: setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1') }, WIN).pb, described: setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1') }, WIN).described, now: NOW }).steps[0];
  assert.ok(mismatch.reasons.includes('platform_mismatch') && mismatch.status === 'unverified');
});

test('conflicting or changed documentation is shown as a conflict and never as verified; an old page is Unverified (stale)', () => {
  const st = [step('Disable SMBv1 on the server.')];
  const changed = setup('windows', 'WIN-CFG-001', { ms_smb1: { ...okRec('ms_smb1'), previous_hash: 'abc' } }, WIN); const [a] = run(changed, {}, st);
  assert.strictEqual(a.status, 'conflict'); assert.ok(a.reasons.includes('changed')); assert.ok(a.citations.length === 1);
  const old = setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1', { retrieved_ts: at(45) }) }, WIN); const [b] = run(old, {}, st); assert.deepStrictEqual([b.status, b.reasons.includes('stale')], ['unverified', true]);
  const fw = setup('windows', 'WIN-CFG-004', { ms_fw: okRec('ms_fw') }, WIN);
  // two sources for one action: one supports it, the other no longer contains its wording
  const two = { ...fw.described, sources: [...fw.described.sources, { ...fw.described.sources[0], ref: 'S2', id: 'ms_fw', url: 'https://learn.microsoft.com/other', state: 'wording_missing', supports: [], missing: [{ step: 'apply', anchor: 'x' }], retrieved_ts: at(1) }] };
  const [c] = V.verify({ steps: [step('Turn the Domain firewall profile on.')], evidenceLines: lines, finding: fw.finding, pb: fw.pb, described: two, now: NOW }).steps;
  assert.strictEqual(c.status, 'conflict'); assert.ok(c.reasons.includes('wording_missing'));
  const fine = run(fw, {}, [step('Turn the Domain firewall profile on.'), step('Turn the Public firewall profile on.')]); assert.deepStrictEqual(fine.map((r) => r.status), ['supported', 'unverified'], 'a step about another profile is not the documented action of THIS check');
});

test('fabricated or malformed citations: unknown evidence refs, source names used as proof, and addresses that are not registered sources', () => {
  const s = setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1') }, WIN);
  const [bad] = run(s, {}, [step('Disable SMBv1 on the server (E99).', { refs: ['E99', 'E2'] })]); assert.strictEqual(bad.status, 'unverified'); assert.ok(bad.reasons.includes('bad_citation')); assert.deepStrictEqual(bad.host_evidence.map((h) => h.ref), ['E2']);
  const [name] = run(s, {}, [step('Disable SMBv1 as the documentation says (E3).', { refs: ['E3'] })]); assert.deepStrictEqual(name.host_evidence, [], 'a line that only names a source is not evidence');
  const [link] = run(s, {}, [step('Disable SMBv1, see https://evil.example/smb and https://learn.microsoft.com/fake/page.')]);
  assert.strictEqual(link.status, 'unverified'); assert.ok(link.reasons.includes('unregistered_url')); assert.strictEqual(link.links_suppressed, true);
  const registered = s.described.sources[0].url; const [ok] = run(s, {}, [step(`Disable SMBv1 (documented at ${registered}).`)]); assert.strictEqual(ok.status, 'supported', 'a link to a registered source is not a fabricated one');
  for (const junk of [{ text: '', phase: 'apply' }, { text: null }, { text: 'x', refs: 'E1' }, {}]) assert.doesNotThrow(() => run(s, {}, [junk]));
  assert.deepStrictEqual(run(s, {}, []), []);
});

test('procedural steps are labelled as such; a finding with no playbook or no source is Unverified with a reason; the summary counts honestly', () => {
  const s = setup('windows', 'WIN-CFG-001', { ms_smb1: okRec('ms_smb1') }, WIN);
  const out = V.verify({ steps: [step('Confirm the setting with the read command.', { phase: 'confirm' }), step('Disable SMBv1 on the server.'), step('Reboot the server.')], evidenceLines: lines, finding: s.finding, pb: s.pb, described: s.described, now: NOW });
  assert.deepStrictEqual(out.steps.map((r) => r.status), ['procedural', 'supported', 'unverified']); assert.deepStrictEqual([out.summary.actionable, out.summary.supported, out.summary.unverified, out.summary.procedural, out.summary.state], [2, 1, 1, 1, 'partial']);
  assert.strictEqual(out.summary.checked_at, at(1));
  const none = V.verify({ steps: [step('Update openssl.')], evidenceLines: lines, finding: { check_id: 'VULN-PACKAGE', platform: '', os: {} }, pb: null, described: { sources: [] }, now: NOW });
  assert.deepStrictEqual([none.steps[0].status, none.steps[0].reasons], ['unverified', ['no_playbook']]); assert.strictEqual(none.summary.state, 'none');
  const nosrc = V.verify({ steps: [step('Disable SMBv1 on the server.')], evidenceLines: lines, finding: s.finding, pb: s.pb, described: { sources: [] }, now: NOW }); assert.deepStrictEqual(nosrc.steps[0].reasons, ['no_source']);
  assert.strictEqual(V.verify({ steps: [], evidenceLines: [], finding: s.finding, pb: s.pb, described: s.described, now: NOW }).summary.state, 'no_actionable');
  for (const k of Object.keys(V.REASON)) assert.ok(V.REASON[k].length > 20, k);
});

test('every playbook anchor used for an action is a quoted passage, and every verify descriptor compiles and matches its own recommended action', () => {
  for (const [id, pb] of Object.entries(P.SERVER)) {
    assert.ok(pb.verify && pb.verify.terms.length, id + ' has a verify descriptor'); for (const t of pb.verify.terms) assert.doesNotThrow(() => new RegExp(t, 'i'));
    for (const k of ['expect', 'forbid', 'needs']) if (pb.verify[k]) assert.doesNotThrow(() => new RegExp(pb.verify[k], 'i'));
  }
  assert.ok(V.matchAction('Set kernel.randomize_va_space = 2', P.SERVER['LNX-SYS-001'].verify).ok); assert.strictEqual(V.matchAction('Set kernel.randomize_va_space = 0', P.SERVER['LNX-SYS-001'].verify).reason, 'contradicts');
  assert.ok(V.matchAction('Set PermitEmptyPasswords no', P.SERVER['LNX-SSH-001'].verify).ok); assert.strictEqual(V.matchAction('Set PermitEmptyPasswords yes', P.SERVER['LNX-SSH-001'].verify).reason, 'contradicts');
  assert.ok(V.matchAction('Run chmod o-rwx /etc/shadow', P.SERVER['LNX-PERM-001'].verify).ok);
  for (const id of ['LNX-SYS-002', 'LNX-SYS-003', 'LNX-SYS-004', 'LNX-PERM-001', 'WIN-CFG-001', 'WIN-CFG-002', 'WIN-CFG-003', 'WIN-CFG-004', 'WIN-CFG-005', 'WIN-CFG-006']) assert.ok(P.SERVER[id].cites.some((c) => c.step === 'apply'), id + ' has an apply passage');
  for (const id of ['LNX-SYS-001', 'LNX-SYS-005', 'LNX-SSH-001', 'LNX-SSH-002']) assert.ok(!P.SERVER[id].cites.some((c) => c.step === 'apply'), id + ' has no registered apply passage, so it can never be verified');
});
