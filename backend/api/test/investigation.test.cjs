'use strict';
// Incident investigation (src/incident/*, routes/investigation.js, the new analyst actions in routes/incidents.js): evidence linkage, risk calculation, outcome vs compromise, analyst audit history,
// AI failures and unsupported claims, notification delivery status. Plain rows and a stubbed database: no ClickHouse, no Ollama.
const test = require('node:test');
const assert = require('node:assert');
const O = require('../src/incident/outcome');
const R = require('../src/incident/risk');
const Mo = require('../src/incident/model');
const AI = require('../src/incident/ai');
const ch = require('../src/ch');

const T = (min) => new Date(Date.parse('2026-11-26T12:00:00Z') - min * 60000).toISOString().replace('T', ' ').replace('Z', '');
const member = (o) => ({ alert_id: 'al-1', ts: T(30), at: T(30), rule_id: 'wazuh-5712', level: 10, source: 'wazuh-ruleset', categories: ['identity'], asset_id: 'a1', hostname: 'web-01', user: 'root', src_ip: '203.0.113.5', dst_ip: '10.0.0.1', process: 'sshd', description: 'sshd: brute force', mitre_ids: ['T1110'], mitre_tactics: ['credential-access'], event_ids: ['ev-1'], ...o });
const alert = (o) => ({ alert_id: 'al-1', ts: T(30), at: T(30), level: 10, rule_id: 'wazuh-5712', groups: ['authentication_failed', 'sshd'], context: JSON.stringify({ fields: { action: 'drop', dstport: '22', protocol: 'tcp' }, matched: [{ correlation: { frequency: 8, timeframe_s: 120, same: ['srcip'] } }] }), event_ids: ['ev-1'], src_ip: '203.0.113.5', dst_ip: '10.0.0.1', asset_id: 'a1', hostname: 'web-01', user: 'root', source: 'wazuh-ruleset', description: 'sshd: brute force', ...o });
const event = (o) => ({ event_id: 'ev-1', ts: T(31), at: T(31), family: 'log', asset_id: 'a1', hostname: 'web-01', user: 'root', src_ip: '203.0.113.5', dst_ip: '10.0.0.1', process: 'sshd', rule_id: 'wazuh-5712', severity: 10, message: 'Failed password for root from 203.0.113.5', data: JSON.stringify({ action: 'DROP', dstport: 22, proto: 'tcp', password: 'hunter2' }), raw: 'raw log password=hunter2', ...o });
const ipOwner = new Map([['10.0.0.1', { asset_id: 'a1', hostname: 'web-01' }]]);

// ------------------------------------------------------------------ outcome vs compromise
test('a firewall outcome comes only from a stated action: blocked, allowed, mixed, or unknown; unknown is never turned into either', () => {
  const net = (events, alerts = [alert({ context: '{}' })]) => O.networkOf({ alerts, events, members: [member()], ipOwner });
  assert.strictEqual(net([event({})]).firewall.state, 'blocked'); assert.match(net([event({})]).firewall.text, /Nothing states that any of this traffic was allowed/);
  assert.strictEqual(net([event({ data: JSON.stringify({ action: 'accept' }) })]).firewall.state, 'allowed');
  assert.strictEqual(net([event({}), event({ event_id: 'ev-2', data: JSON.stringify({ action: 'allow' }) })]).firewall.state, 'mixed');
  const unknown = net([event({ data: '{}' })]); assert.strictEqual(unknown.firewall.state, 'unknown'); assert.match(unknown.firewall.text, /not known whether the traffic was blocked or allowed/);
  const odd = net([event({ data: JSON.stringify({ action: 'quarantine-review' }) })]); assert.strictEqual(odd.firewall.state, 'unknown'); assert.match(odd.firewall.text, /action word this page does not classify: quarantine-review/);
  assert.match(O.networkOf({ alerts: [], events: [], members: [], ipOwner }).firewall.text, /No alert or event is linked/);
});
test('unavailable network values say they are unavailable and why; direction is labelled recorded or inferred', () => {
  const none = O.networkOf({ alerts: [alert({ src_ip: '', dst_ip: '', context: '{}' })], events: [], members: [], ipOwner });
  assert.strictEqual(none.source.value, null); assert.match(none.source.why, /No source address is recorded/); assert.strictEqual(none.destination.value, null); assert.strictEqual(none.direction.value, null); assert.match(none.direction.why, /No source or destination/); assert.strictEqual(none.signature.value, null); assert.match(none.signature.why, /No linked record carries a signature/);
  const full = O.networkOf({ alerts: [alert({ context: '{}' })], events: [event({ data: JSON.stringify({ action: 'drop', signature: 'ET SCAN SSH BruteForce', dstport: 22 }) })], members: [], ipOwner });
  assert.deepStrictEqual([full.source.value, full.destination.value, full.destination.owner, full.direction.value, full.ports], ['203.0.113.5', '10.0.0.1', 'web-01', 'inbound', ['22']]); assert.match(full.direction.basis, /^inferred/); assert.match(full.signature.basis, /event record ev-1/);
  assert.strictEqual(O.directionOf('10.0.0.1', '8.8.8.8', 'inbound').basis, 'recorded by the source record'); assert.strictEqual(O.directionOf('10.0.0.1', '10.0.0.2', '').value, 'internal'); assert.strictEqual(O.directionOf('10.0.0.1', '8.8.8.8', '').value, 'outbound');
});
test('compromise is an analyst conclusion or indicators or "not established": never severity or confidence', () => {
  const none = O.compromiseOf(null, []); assert.strictEqual(none.state, 'not_established'); assert.match(none.cannot_conclude.join(' '), /not evidence that anything was compromised/); assert.match(none.label, /Not established/);
  const ind = O.indicatorsOf({ alerts: [alert({ alert_id: 'f1', groups: ['authentication_failed'], ts: T(40) }), alert({ alert_id: 's1', groups: ['authentication_success'], ts: T(30) })], members: [], network: O.networkOf({ alerts: [], events: [], members: [], ipOwner }) });
  assert.strictEqual(ind[0].key, 'success_after_failures'); assert.match(ind[0].text, /can be a guess that worked or an ordinary typo/); assert.deepStrictEqual(ind[0].refs.map((r) => r.id), ['s1', 'f1']);
  assert.strictEqual(O.compromiseOf(null, ind).state, 'indicators_present'); assert.match(O.compromiseOf(null, ind).label, /not established/i);
  const confirmed = O.compromiseOf({ value: 'attack_confirmed', by: 'ann', ts: 't', note: 'EDR shows the implant' }, []); assert.strictEqual(confirmed.state, 'confirmed_by_analyst'); assert.strictEqual(confirmed.by, 'ann'); assert.match(confirmed.cannot_conclude[0], /recorded conclusion of a person/);
  assert.strictEqual(O.compromiseOf({ value: 'benign', by: 'bob' }, ind).state, 'ruled_out_by_analyst'); assert.strictEqual(O.compromiseOf({ value: 'suspicious', by: 'bob' }, []).state, 'indicators_present');
});
test('the attempt, the firewall outcome and the compromise assessment are separate fields on the overview', async () => {
  const hh = harness(); try {
    const d = await hh.routes.get('GET /incident/:id/:tab')(req({ params: { id: 'inc-1', tab: 'overview' } }));
    assert.ok(d.outcome.attempt.startsWith('Attempt observed')); assert.strictEqual(d.outcome.firewall.state, 'blocked'); assert.strictEqual(d.outcome.compromise.state, 'not_established');
    assert.strictEqual(d.concepts.severity.value, 'high'); assert.ok(d.concepts.risk.parts.length === 4 && d.concepts.confidence.parts.length >= 1); assert.notStrictEqual(d.concepts.compromise, d.concepts.severity);
    assert.match(d.summary, /These are detections and attempts\./); assert.ok(!/compromised|succeeded/i.test(d.summary.replace(/not established/i, '')), 'the summary never asserts an outcome');
  } finally { hh.restore(); }
});

// ------------------------------------------------------------------ risk, confidence, gaps
const incRow = (o) => ({ incident_id: 'inc-1', created_ts: T(60), first_ts: T(40), last_ts: T(5), title: 'sshd: brute force on web-01 (+3 related alerts)', severity: 'high', risk_score: 56, confidence: 'medium', confidence_score: 55, stage: 'credential-access', alert_count: 4, evidence_hash: 'h1', merged_into: '', alert_state: 'raised', alert_ts: T(4), alert_updates: 0, synthetic: 0,
  detail: JSON.stringify({ rules: ['wazuh-5712', 'wazuh-5760'], categories: ['identity', 'network'], tactics: ['credential-access'], severity_reasons: ['highest alert level 10 (high)'], base_severity: 'high', confidence_reasons: [], priority: 60, priority_notes: ['host web-01 is marked critical criticality, so its priority is raised x1.10'], entities: { hosts: [{ asset_id: 'a1', hostname: 'web-01' }], users: ['root'], src_ips: ['203.0.113.5'], dst_ips: ['10.0.0.1'], processes: ['sshd'] },
    guidance: { investigate: ['Check the sign-in records'], contain: [], remediate: [], verify_before_disruptive_action: ['Confirm it is not an authorised scan'] }, timeline: [{ first: T(40), last: T(30), count: 12, rule_id: 'wazuh-5712', description: 'sshd: brute force', host: 'web-01', asset_id: 'a1', user: 'root', src_ip: '203.0.113.5', dst_ip: '10.0.0.1', level: 10, areas: ['identity'], detected_by: 'Wazuh rule', alert_ids: ['al-1'], mitre: ['T1110'] }, { first: T(20), last: T(5), count: 3, rule_id: 'wazuh-5760', description: 'sshd: authentication failed', host: 'web-01', asset_id: 'a1', user: 'root', src_ip: '203.0.113.5', dst_ip: '10.0.0.1', level: 5, areas: ['network'], detected_by: 'Wazuh rule', alert_ids: ['al-2'], mitre: [] }], ...(o && o.detail) }), ...o });
const mems = () => [member({}), member({ alert_id: 'al-2', rule_id: 'wazuh-5760', level: 5, categories: ['network'], ts: T(20), event_ids: ['ev-2'], mitre_ids: [], mitre_tactics: [] }), member({ alert_id: 'al-3', rule_id: 'wazuh-5712', ts: T(18), event_ids: [] }), member({ alert_id: 'al-4', rule_id: 'wazuh-5712', ts: T(10), event_ids: [] })];
test('the risk score is recomputed from the stored alerts, component by component, and checked against the stored value', () => {
  const r = R.riskBreakdown(incRow({}), JSON.parse(incRow({}).detail), mems());
  assert.deepStrictEqual(r.parts.map((p) => [p.key, p.points]), [['highest_level', 50], ['rule_diversity', 6], ['telemetry_areas', 5], ['progression', 0]]); assert.strictEqual(r.calculated, 61); assert.strictEqual(r.score, 56); assert.strictEqual(r.verified, false); assert.match(r.note, /components add up to 61, but the stored score is 56/);
  const ok = R.riskBreakdown(incRow({ risk_score: 61 }), JSON.parse(incRow({}).detail), mems()); assert.strictEqual(ok.verified, true); assert.match(ok.note, /add up to the stored score/); assert.match(ok.meaning, /not a probability/);
  const sampled = R.riskBreakdown(incRow({ risk_score: 61, alert_count: 90 }), JSON.parse(incRow({}).detail), mems()); assert.strictEqual(sampled.verified, false); assert.match(sampled.note, /Only 4 of 90 alerts are stored/);
  const bumped = R.riskBreakdown(incRow({ risk_score: 71, severity: 'critical' }), { ...JSON.parse(incRow({}).detail), severity_reasons: ['activity spans 3 ATT&CK tactics'] }, mems()); assert.strictEqual(bumped.parts[3].points, 10); assert.strictEqual(bumped.verified, true);
  const c = R.confidenceBreakdown(incRow({ confidence_score: 55, confidence: 'medium' }), JSON.parse(incRow({}).detail), mems()); assert.deepStrictEqual(c.parts.map((p) => [p.key, p.points]), [['base', 20], ['rules', 15], ['areas', 10]]); assert.strictEqual(c.calculated, 45); assert.strictEqual(c.verified, false);
  assert.match(c.meaning, /not a probability and says nothing about whether an attack succeeded/);
});
test('missing telemetry and unmapped assets are listed with their effect, and never change the scores', () => {
  const net = O.networkOf({ alerts: [alert({ context: '{}' })], events: [], members: [], ipOwner: new Map() });
  const gaps = R.gapsOf({ members: [member({ asset_id: '' })], events: [], eventIdsWanted: ['ev-1', 'ev-9'], assets: [{ hostname: 'web-01', criticality: '', last_seen: new Date(Date.now() - 3 * 86400000).toISOString() }], network: net, detail: { timeline_truncated: true }, ipOwner: new Map() });
  const by = Object.fromEntries(gaps.map((g) => [g.key, g])); for (const k of ['unmapped_alerts', 'unmapped_ips', 'events_missing', 'no_firewall_action', 'no_criticality', 'stale_asset', 'timeline_truncated']) assert.ok(by[k], k);
  assert.match(by.no_criticality.effect, /Queue priority only.*Severity, risk and confidence never use it/); for (const k of ['unmapped_alerts', 'unmapped_ips', 'events_missing', 'no_firewall_action', 'stale_asset']) assert.match(by[k].effect, /No effect on (severity, risk or confidence|the scores)/);
});

// ------------------------------------------------------------------ detections
test('each detection row has severity, risk points, match count, kind with an explanation, threshold and first/last observed', () => {
  const rows = O.detectionRows(mems(), [alert({}), alert({ alert_id: 'al-2', rule_id: 'wazuh-5760', groups: ['sshd'], context: '{}' })], JSON.parse(incRow({}).detail).timeline);
  const a = rows.find((r) => r.rule_id === 'wazuh-5712'); const b = rows.find((r) => r.rule_id === 'wazuh-5760');
  assert.deepStrictEqual([a.severity_band, a.level, a.risk_points, a.matches, a.kind, a.kind_label], ['high', 10, 50, 12, 'rule', 'Rule-based']); assert.strictEqual(a.threshold, '8 matching events within 120 seconds with the same srcip'); assert.strictEqual(a.counted_from, 'all alerts of the incident'); assert.ok(a.first_observed < a.last_observed);
  assert.strictEqual(b.threshold, null, 'no threshold is invented when the alert recorded none'); assert.strictEqual(b.matches, 3);
  assert.match(a.kind_explanation, /does not say .*malicious|not that the activity is malicious/);
  for (const [src, groups, kind] of [['ueba', [], 'behavioral'], ['ai-detector', [], 'statistical'], ['ioc', [], 'signature'], ['wazuh-ruleset', ['ids'], 'signature'], ['native', [], 'rule'], ['custom-rule', [], 'rule']]) assert.strictEqual(O.detectionKind(src, groups), kind, src);
  assert.strictEqual(O.thresholdOf(JSON.stringify({ matched: [{ rule_id: 'x' }] })).single, true); assert.strictEqual(O.thresholdOf('{}'), null);
});

// ------------------------------------------------------------------ evidence linkage
test('every alert links its events, and a linked event that cannot be found is reported as missing, not dropped', () => {
  const ev = Mo.evidenceOf({ members: mems().slice(0, 2), alerts: [alert({}), alert({ alert_id: 'al-2', event_ids: ['ev-2'] })], events: [event({})], eventIdsWanted: ['ev-1', 'ev-2'] });
  assert.deepStrictEqual(ev.alerts.map((a) => [a.ref, a.alert_id, a.event_ids, a.href]), [['A1', 'al-1', ['ev-1'], '#/event?index=alerts&id=al-1'], ['A2', 'al-2', ['ev-2'], '#/event?index=alerts&id=al-2']]);
  assert.deepStrictEqual(ev.events.map((e) => [e.event_id, e.found, e.linked_by]), [['ev-1', true, ['A1']], ['ev-2', false, ['A2']]]); assert.strictEqual(ev.events[0].href, '#/event?index=events&id=ev-1'); assert.strictEqual(ev.events[1].href, '');
  assert.deepStrictEqual(ev.counts, { alerts: 2, alerts_stored: 2, events_linked: 2, events_found: 1, events_missing: 1 });
});
test('raw events are sanitised: secrets are redacted in text, structured fields and the raw line; control characters are removed', () => {
  const v = Mo.rawEventView(event({ message: 'login ok password=hunter2 token: abcd1234efgh\u0007', raw: 'Authorization: Bearer abcdefghijklmnopqrstuv', data: JSON.stringify({ user: 'bob', api_key: 'KEY123', nested: { client_secret: 'zzz', note: 'url https://u:pw@host/x' } }) }));
  const all = JSON.stringify(v); assert.ok(!/hunter2|abcd1234efgh|KEY123|zzz|:pw@|abcdefghijklmnopqrstuv/.test(all), all); assert.strictEqual(v.data.api_key, '[REDACTED]'); assert.strictEqual(v.data.nested.client_secret, '[REDACTED]'); assert.ok(!/\u0007/.test(v.message)); assert.match(v.sanitised, /stored record is unchanged/);
});

// ------------------------------------------------------------------ analyst history: who changed what and when
const act = (o) => ({ action_id: 'ia-1', ts: T(20), at: T(20), user: 'ann', role: 'analyst', action: 'review', new_status: 'investigating', reason: '', note: '', data: {}, ...o });
test('the audit trail keeps every action with who, role, when, the status before and after, the note and the evidence snapshot; a conclusion is the analyst\'s and reopening clears it', () => {
  const snap = { evidence_hash: 'h0', alert_count: 3, last_ts: '2026-11-26T11:30:00.000Z', severity: 'high', risk_score: 50, confidence: 'medium' };
  const actions = [act({}), act({ action_id: 'ia-2', ts: T(15), action: 'acknowledge', new_status: '', data: { snapshot: snap } }), act({ action_id: 'ia-3', ts: T(14), user: 'bob', action: 'assign', new_status: '', data: { assignee: 'bob' } }),
    act({ action_id: 'ia-4', ts: T(10), action: 'conclude', new_status: '', note: 'EDR shows the implant on web-01', data: { conclusion: 'attack_confirmed', snapshot: snap } }), act({ action_id: 'ia-5', ts: T(5), action: 'resolve', new_status: 'resolved', note: 'Host rebuilt', data: { snapshot: snap } })];
  const hist = Mo.historyOf(actions); assert.deepStrictEqual(hist.map((x) => [x.user, x.label, x.from_status, x.to_status]), [['ann', 'Started investigation', 'new', 'investigating'], ['ann', 'Acknowledged', '', ''], ['bob', 'Changed the owner', '', ''], ['ann', 'Recorded a conclusion', '', ''], ['ann', 'Resolved', 'investigating', 'resolved']]);
  assert.strictEqual(hist[2].detail, 'owner → bob'); assert.strictEqual(hist[3].detail, 'conclusion → Attack confirmed'); assert.strictEqual(hist[3].snapshot.evidence_hash, 'h0'); assert.strictEqual(hist[4].note, 'Host rebuilt'); assert.ok(hist.every((x) => x.ts && x.role));
  const concl = Mo.conclusionOf(actions); assert.deepStrictEqual([concl.value, concl.by, concl.role, concl.note], ['attack_confirmed', 'ann', 'analyst', 'EDR shows the implant on web-01']); assert.strictEqual(concl.snapshot.alert_count, 3);
  const st = Mo.stateOf(actions); assert.deepStrictEqual([st.status, st.status_by, st.assignee, st.acknowledged.by], ['resolved', 'ann', 'bob', 'ann']);
  assert.strictEqual(Mo.conclusionOf([...actions, act({ action_id: 'ia-6', action: 'reopen', new_status: 'investigating' })]), null, 'reopening clears the conclusion; the trail above is untouched');
  assert.strictEqual(Mo.conclusionOf([act({ action: 'dismiss', new_status: 'dismissed', reason: 'false_positive', note: 'scanner' })]).value, 'false_positive');
  assert.strictEqual(Mo.notes([act({ action: 'note', new_status: '', note: 'first' }), act({ action_id: 'n2', action: 'note', new_status: '', note: 'second' })])[0].text, 'second');
});

// ------------------------------------------------------------------ notifications: delivered only when the provider confirmed it
test('a notification counts as delivered only when the provider confirmed it', () => {
  const row = (o) => ({ dedupe_key: 'k' + Math.random(), kind: 'raised', severity: 'high', status: 'sent', attempts: 1, next_attempt_ts: '1970-01-01 00:00:00.000', last_error: '', http_status: 200, created_ts: T(30), sent_ts: T(29), ...o });
  const n = Mo.notificationsOf([row({}), row({ status: 'sent', http_status: 0, created_ts: T(28) }), row({ status: 'sent', sent_ts: '1970-01-01 00:00:00.000', created_ts: T(27) }), row({ status: 'failed', http_status: 429, attempts: 3, last_error: 'HTTP 429: rate limited by Slack', created_ts: T(26), next_attempt_ts: T(-5) }),
    row({ status: 'dead', attempts: 12, last_error: 'HTTP 404', created_ts: T(25) }), row({ status: 'pending', attempts: 0, created_ts: T(24) }), row({ status: 'sending', created_ts: T(23) }), row({ status: 'cancelled', created_ts: T(22) }), row({ kind: 'test', created_ts: T(21) }), row({ status: 'weird', created_ts: T(20) })]);
  assert.deepStrictEqual(n.map((x) => [x.status, x.confirmed]), [['unknown', false], ['delivered', true], ['cancelled', false], ['in_progress', false], ['queued', false], ['gave_up', false], ['failed', false], ['unconfirmed', false], ['unconfirmed', false], ['delivered', true]]);
  const sentNo200 = n.find((x) => x.status_label.startsWith('Recorded as sent, but without')); assert.strictEqual(sentNo200.confirmed, false); assert.strictEqual(sentNo200.delivered_at, '');
  const delivered = n.filter((x) => x.confirmed); assert.strictEqual(delivered.length, 2); assert.ok(delivered.every((x) => x.delivered_at && x.channel === 'Slack' && x.attempts >= 1)); assert.ok(delivered.some((x) => x.type === 'Test message') && delivered.some((x) => x.type === 'Incident raised'));
  const failed = n.find((x) => x.status === 'failed'); assert.deepStrictEqual([failed.attempts, failed.last_error, failed.delivered_at, failed.status_label], [3, 'HTTP 429: rate limited by Slack', '', 'Not delivered: the last attempt failed']);
  assert.match(n.find((x) => x.status === 'gave_up').status_label, /Not delivered: gave up/); assert.match(n.find((x) => x.status === 'queued').status_label, /Queued: not sent yet/); assert.match(n.find((x) => String(x.status_label).startsWith('Unrecognised')).status_label, /not counted as delivered/);
});

// ------------------------------------------------------------------ the AI assessment: failures and unsupported claims
const analysisRow = (result, o) => ({ analysis_id: 'an-1', analysis_ts: T(3), status: 'ok', model: 'qwen2.5:3b', prompt_version: 'incident-analysis/2', schema_version: 'incident-analysis/2', evidence_hash: 'h1', evidence_refs: JSON.stringify({ E1: ['al-1'], E2: ['al-2'] }), validation: '{}', duration_ms: 4000, error: '',
  result: JSON.stringify({ summary: 'Repeated failed sign-ins from 203.0.113.5 against web-01.', attack_stage: 'credential-access', claims: [{ text: 'Failed sign-ins from 203.0.113.5 were recorded on web-01.', kind: 'observed', refs: ['E1'] }, { text: 'It may be a password-guessing attempt.', kind: 'hypothesis', refs: ['E1'] }], impact: 'If real, an account could be guessed.', benign_explanations: ['A misconfigured service.'], uncertainty: 'The records do not show a successful sign-in.', next_steps: { investigate: ['Review the sign-ins.'], contain: [], remediate: [], verify: [] }, questions: ['Did any sign-in succeed?'], evidence_gaps: ['No firewall action is recorded.'], ...result }), ...o });
const aiIn = (analyses, extra) => ({ incident: incRow({}), detail: JSON.parse(incRow({}).detail), members: mems(), alerts: [alert({})], events: [event({})], analyses, requests: [], failures: [], inventoryNames: ['web-01', 'db-01', 'payroll-01'], model: { state: 'ready' }, now: Date.parse('2026-11-26T12:00:00Z'), ...extra });
test('AI unavailable, failed, invalid or absent: each has its own message and the rest of the page is unaffected', () => {
  assert.strictEqual(AI.aiView(aiIn([])).status, 'none'); assert.match(AI.aiView(aiIn([])).message, /computed without it/);
  for (const [st, re] of [['unavailable', /unreachable/], ['failed', /model request failed/], ['invalid', /failed validation and was discarded/]]) { const v = AI.aiView(aiIn([analysisRow({}, { status: st, result: '', error: 'x' })])); assert.strictEqual(v.status, st); assert.match(v.message, re); assert.match(v.message, /rest of the investigation is unaffected/); assert.strictEqual(v.analysis, null); }
  assert.strictEqual(AI.aiView(aiIn([analysisRow({}, { result: 'not json' })])).status, 'invalid');
});
test('citations resolve to this incident\'s alerts and events with their times; the analysis is labelled a hypothesis and not a probability', () => {
  const v = AI.aiView(aiIn([analysisRow({})])); assert.strictEqual(v.status, 'ok'); assert.strictEqual(v.stale, false); const c = v.analysis.claims[0];
  assert.strictEqual(c.kind, 'observed'); assert.strictEqual(c.citations[0].ref, 'E1'); assert.strictEqual(c.citations[0].alerts[0].alert_id, 'al-1'); assert.ok(c.citations[0].alerts[0].ts); assert.strictEqual(c.citations[0].alerts[0].events[0].event_id, 'ev-1'); assert.strictEqual(c.citations[0].alerts[0].events[0].found, true); assert.match(c.support, /observed · 1 cited detection group/);
  assert.match(v.labels.hypothesis, /not a finding of fact/); assert.match(v.labels.confidence, /gives no probability/); assert.match(v.labels.not_changed, /changes no severity, risk, status or notification/); assert.deepStrictEqual(v.analysis.questions, ['Did any sign-in succeed?']); assert.deepStrictEqual(v.analysis.evidence_gaps, ['No firewall action is recorded.']);
  assert.ok(v.analysis.mitre_from_rules.every((m) => /^https:\/\/attack\.mitre\.org\/techniques\//.test(m.url) && /not by the model/.test(m.source)));
  assert.strictEqual(AI.aiView(aiIn([analysisRow({}, { evidence_hash: 'old' })])).stale, true);
});
test('unsupported AI statements are withheld and listed: no citation, attack outcome, response done, invented address or host, unmapped stage', () => {
  const claims = [{ text: 'The attacker moved to the database.', kind: 'observed', refs: ['E1'] }, { text: 'Logins were seen from 198.51.100.77.', kind: 'observed', refs: ['E1'] }, { text: 'The traffic was seen.', kind: 'observed', refs: [] }, { text: 'The attack succeeded.', kind: 'hypothesis', refs: ['E1'] }, { text: 'It may involve payroll-01.', kind: 'hypothesis', refs: ['E1'] },
    { text: 'The source address has been blocked.', kind: 'hypothesis', refs: ['E1'] }, { text: 'Failed sign-ins from 203.0.113.5 were recorded.', kind: 'observed', refs: ['E1'] }];
  const v = AI.aiView(aiIn([analysisRow({ claims, attack_stage: 'exfiltration', summary: 'web-01 was compromised.', questions: ['Run mimikatz on web-01?'] })]));
  assert.deepStrictEqual(v.analysis.claims.map((c) => c.text), ['Failed sign-ins from 203.0.113.5 were recorded.']); const why = v.withheld.map((w) => w.reason).join(' | ');
  for (const re of [/attack outcome|attacker moved|attack or movement happened/, /198\.51\.100\.77/, /cites no alert of this incident/, /payroll-01/, /response action was carried out/, /compromised|attack or movement/]) assert.match(why, re, String(re));
  assert.strictEqual(v.analysis.summary, ''); assert.deepStrictEqual(v.analysis.questions, []); assert.strictEqual(v.analysis.stage.supported_by_rules, false); assert.match(v.analysis.stage.note, /no rule in this incident maps to it.*not an ATT&CK mapping/);
  assert.strictEqual(AI.aiView(aiIn([analysisRow({ claims: [{ text: 'x', kind: 'observed', refs: ['E9'] }] })])).analysis.claims.length, 0, 'a reference the analysis never had resolves to nothing');
});
test('a requested analysis is running, done or failed; a request that cannot reach the model fails at once instead of waiting', () => {
  const now = Date.parse('2026-11-26T12:00:00Z'); const asked = { ts: T(1), user: 'ann', data: {} };
  assert.strictEqual(AI.jobOf([asked], [], now).state, 'running'); assert.strictEqual(AI.jobOf([{ ...asked, ts: T(15) }], [], now).status, 'lost'); assert.strictEqual(AI.jobOf([], [], now), null);
  assert.strictEqual(AI.jobOf([asked], [{ analysis_ts: T(0), status: 'ok' }], now).state, 'done'); assert.strictEqual(AI.jobOf([asked], [{ analysis_ts: T(0), status: 'unavailable' }], now).state, 'failed');
  const f = AI.jobOf([asked], [], now, [{ ts: T(0), data: { kind: 'unreachable' } }]); assert.deepStrictEqual([f.state, f.status], ['failed', 'unreachable']); assert.match(f.why, /could not be reached/);
  assert.match(AI.jobOf([asked], [], now, [{ ts: T(0), data: { kind: 'old_service' } }]).why, /deploy the new ai image/);
});

// ------------------------------------------------------------------ the routes
const auth = require('../src/auth');
function harness(over = {}) {
  const routes = new Map(); const h = (perm, fn) => [perm, fn]; const A = { get: (p, perm, fn) => routes.set('GET ' + p, fn), post: (p, perm, fn) => routes.set('POST ' + p, fn) };
  require('../src/routes/investigation')(A, h); require('../src/routes/incidents')(A, h); const real = { q: ch.query, i: ch.insert }; const inserted = [];
  const data = { inc: [incRow({})], actions: [], members: mems(), analyses: [], alerts: [alert({}), alert({ alert_id: 'al-2', event_ids: ['ev-2'], context: '{}' })], events: [event({})], notes: [], assets: [{ asset_id: 'a1', hostname: 'web-01', os_name: 'Ubuntu', os_version: '22.04', ips: ['10.0.0.1'], agent_version: '1.5.0', seen_at: T(1), inventory_at: T(2) }], owners: [{ asset_id: 'a1', hostname: 'web-01', host_ips: ['10.0.0.1'] }], ...over };
  ch.query = async (sql) => {
    const rules = [['SELECT i.merged_into AS merged_into', 'cur'], ['FROM siem.incidents AS i FINAL WHERE i.incident_id', 'inc'], ['FROM siem.incident_actions WHERE', 'actions'], ['FROM siem.incident_members', 'members'], ['FROM siem.incident_analyses', 'analyses'], ['FROM siem.alerts WHERE alert_id IN', 'alerts'], ['FROM siem.events WHERE event_id IN', 'events'], ['FROM siem.slack_outbox', 'notes'],
      ['FROM siem.assets WHERE asset_id IN', 'assets'], ['HAVING hasAny', 'owners'], ['FROM siem.asset_attributes', 'attrs'], ['FROM siem.assets GROUP BY asset_id LIMIT 5000', 'inventory'], ['FROM siem.response_actions', 'responses']];
    const k = (rules.find(([m]) => sql.includes(m)) || [])[1]; const v = k === 'attrs' ? (over.attrs || []) : k === 'inventory' ? [{ hostname: 'web-01' }, { hostname: 'payroll-01' }] : k === 'responses' ? [] : k === 'cur' ? [{ merged_into: '', evidence_hash: 'h1', alert_count: 4, last_ts: T(5), severity: 'high', risk_score: 56, confidence: 'medium', status: (over.status || 'new') }] : data[k];
    if (v instanceof Error) throw v; if (v === undefined) throw new Error('unexpected query ' + sql.slice(0, 70)); return v;
  };
  ch.insert = async (t, r) => { inserted.push([t, ...r]); data.actions = [...data.actions, { ...r[0], at: r[0].ts, data: r[0].data }]; };
  return { routes, data, inserted, restore: () => { ch.query = real.q; ch.insert = real.i; } };
}
const req = (o = {}) => ({ user: { name: 'ann', role: 'analyst' }, query: {}, body: {}, params: {}, ...o });
const get = (hh, tab, o) => hh.routes.get('GET /incident/:id/:tab')(req({ params: { id: 'inc-1', tab }, ...o }));
test('every section answers for the same incident and keeps the header; an unknown section, a bad id and a missing incident are refused', async () => {
  const hh = harness(); try {
    for (const tab of ['overview', 'evidence', 'timeline', 'network', 'blast', 'detections', 'assets', 'ai', 'actions', 'events']) { const d = await get(hh, tab); assert.ok(!d.__status, tab + ' ' + JSON.stringify(d).slice(0, 120)); assert.strictEqual(d.header.incident_id, 'inc-1', tab); assert.strictEqual(d.header.alert_count, 4); assert.ok(d.header.first_detected && d.header.latest_activity && d.header.duration_s === 2100, tab); }
    assert.strictEqual((await get(hh, 'nope')).__status, 404); assert.strictEqual((await hh.routes.get('GET /incident/:id/:tab')(req({ params: { id: 'bad id!', tab: 'overview' } }))).__status, 400);
    hh.data.inc = []; assert.strictEqual((await get(hh, 'overview')).__status, 404); hh.data.inc = [incRow({ merged_into: 'inc-2' })]; const m = await get(hh, 'overview'); assert.strictEqual(m.__status, 404); assert.strictEqual(m.merged_into, 'inc-2');
  } finally { hh.restore(); }
});
test('the overview shows the facts with unavailable values explained, the separate concepts and the gaps', async () => {
  const hh = harness({ events: [], alerts: [alert({ src_ip: '', dst_ip: '', context: '{}' })] }); try {
    const d = await get(hh, 'overview'); assert.strictEqual(d.facts.firewall_action.value, null); assert.match(d.facts.firewall_action.why, /not known whether/); assert.strictEqual(d.facts.signature.value, null); assert.ok(d.facts.signature.why);
    assert.deepStrictEqual([d.header.title.slice(0, 20), d.header.status, d.header.assignee, d.header.alert_count], ['sshd: brute force on', 'new', '', 4]); assert.ok(d.gaps.some((g) => g.key === 'events_missing') && d.gaps.some((g) => g.key === 'no_firewall_action')); assert.match(d.next_step.text, /Acknowledge the incident/);
    assert.deepStrictEqual(Object.keys(d.concepts).sort(), ['compromise', 'confidence', 'firewall_outcome', 'priority', 'risk', 'severity']); assert.match(d.concepts.priority.meaning, /changes no severity, risk or confidence/); assert.match(d.header.label, /AI assessment is a separate, labelled hypothesis/);
  } finally { hh.restore(); }
});
test('a source that cannot be read becomes a note on the page, not a blank and not an error; the incident itself still opens', async () => {
  const hh = harness({ notes: new Error('clickhouse: Code: 60. Table siem.slack_outbox does not exist (UNKNOWN_TABLE)'), events: new Error('timeout'), assets: new Error('timeout') }); const quiet = console.error; console.error = () => {};
  try { const d = await get(hh, 'overview'); assert.ok(d.header.notes.some((n) => /slack_outbox does not exist yet/.test(n))); assert.ok(d.header.notes.some((n) => /linked events could not be read/.test(n))); assert.strictEqual(d.notification_summary.total, 0); assert.strictEqual(d.header.incident_id, 'inc-1'); } finally { console.error = quiet; hh.restore(); }
});
test('the notification delivery section lists provider-confirmed results only as delivered', async () => {
  const hh = harness({ notes: [{ dedupe_key: 'k1', kind: 'raised', severity: 'high', status: 'sent', attempts: 1, next_attempt_ts: T(0), last_error: '', http_status: 200, created_ts: T(30), sent_ts: T(29) }, { dedupe_key: 'k2', kind: 'updated', severity: 'high', status: 'failed', attempts: 4, next_attempt_ts: T(-3), last_error: 'HTTP 429', http_status: 429, created_ts: T(10), sent_ts: '1970-01-01 00:00:00.000' }] }); try {
    const o = await get(hh, 'overview'); assert.deepStrictEqual(o.notification_summary, { total: 2, delivered: 1, not_delivered: 1 });
    const t = await get(hh, 'timeline', { query: { kind: 'notification' } }); assert.deepStrictEqual(t.rows.map((r) => r.detail), ['Delivered (confirmed by Slack)', 'Not delivered: the last attempt failed']);
  } finally { hh.restore(); }
});
test('the timeline merges detections, events, analyst actions and notifications on one clock and filters by kind', async () => {
  const hh = harness({ actions: [act({ ts: T(25), at: T(25) })] }); try {
    const t = await get(hh, 'timeline'); assert.ok(['detection', 'event', 'analyst'].every((k) => t.counts[k] > 0), JSON.stringify(t.counts)); assert.deepStrictEqual(t.rows.map((r) => r.ts), [...t.rows.map((r) => r.ts)].sort());
    const only = await get(hh, 'timeline', { query: { kind: 'analyst' } }); assert.ok(only.rows.length === 1 && only.rows[0].title.startsWith('ann')); assert.strictEqual((await get(hh, 'timeline', { query: { kind: 'bogus' } })).kind, '');
  } finally { hh.restore(); }
});
test('the raw events section is sanitised and pages; a missing event is listed', async () => {
  const hh = harness({ members: mems().map((m) => ({ ...m, event_ids: ['ev-1', 'ev-9'] })) }); try { const d = await get(hh, 'events'); assert.ok(!/hunter2/.test(JSON.stringify(d))); assert.strictEqual(d.total, 1); assert.ok(d.missing.includes('ev-9') && d.missing_total === 2, JSON.stringify([d.missing, d.missing_total])); assert.match(d.sanitised, /\[REDACTED\]/); } finally { hh.restore(); }
});

// ------------------------------------------------------------------ analyst workflow through the existing audited endpoint
test('acknowledge and conclude are recorded with who, when, the evidence snapshot and an audit entry; "attack confirmed" needs the analyst\'s own confirmation and a real reason', async () => {
  const hh = harness(); const post = (body, user) => hh.routes.get('POST /incidents/:id/actions')(req({ params: { id: 'inc-1' }, body, ...(user ? { user } : {}) })); try {
    const ack = await post({ action: 'acknowledge' }); assert.strictEqual(ack.ok, true); const row = hh.inserted.find(([t, r]) => t === 'incident_actions' && r.action === 'acknowledge')[1]; assert.deepStrictEqual([row.user, row.role, row.new_status], ['ann', 'analyst', '']); const d = JSON.parse(row.data); assert.deepStrictEqual(d.snapshot, { evidence_hash: 'h1', alert_count: 4, last_ts: T(5), severity: 'high', risk_score: 56, confidence: 'medium' });
    assert.match((await post({ action: 'conclude', note: 'long enough note', data: { conclusion: 'nope' } })).error, /data\.conclusion must be one of/); assert.match((await post({ action: 'conclude', note: 'abc', data: { conclusion: 'benign' } })).error, /at least 5 characters/);
    assert.match((await post({ action: 'conclude', note: 'EDR shows the implant on the host', data: { conclusion: 'attack_confirmed' } })).error, /send confirm: true/); assert.match((await post({ action: 'conclude', note: 'short note', confirm: true, data: { conclusion: 'attack_confirmed' } })).error, /at least 15 characters/);
    assert.strictEqual((await post({ action: 'conclude', note: 'EDR shows the implant on the host', confirm: true, data: { conclusion: 'attack_confirmed' } }, { name: 'viewer1', role: 'viewer' })).__status, 403, 'a viewer cannot record a conclusion');
    const ok = await post({ action: 'conclude', note: 'EDR shows the implant on the host', confirm: true, data: { conclusion: 'attack_confirmed' } }); assert.strictEqual(ok.ok, true); assert.strictEqual(ok.status, 'new', 'a conclusion does not change the status');
    const c = hh.inserted.filter(([t, r]) => r.action === 'conclude').pop()[1]; assert.deepStrictEqual([c.user, c.role, c.new_status, JSON.parse(c.data).conclusion, JSON.parse(c.data).snapshot.evidence_hash], ['ann', 'analyst', '', 'attack_confirmed', 'h1']);
    const hist = await get(hh, 'actions'); assert.deepStrictEqual(hist.history.map((x) => x.label), ['Acknowledged', 'Recorded a conclusion']); assert.strictEqual(hist.workflow.conclusion.value, 'attack_confirmed'); assert.strictEqual(hist.workflow.conclusion.by, 'ann'); assert.strictEqual(hist.workflow.acknowledged.by, 'ann');
    const ov = await get(hh, 'overview'); assert.strictEqual(ov.concepts.compromise.state, 'confirmed_by_analyst'); assert.strictEqual(ov.concepts.compromise.by, 'ann');
  } finally { hh.restore(); }
});
test('a status change keeps the original evidence snapshot and the earlier history', async () => {
  const hh = harness(); const post = (body) => hh.routes.get('POST /incidents/:id/actions')(req({ params: { id: 'inc-1' }, body })); try {
    await post({ action: 'review' }); const r = await post({ action: 'dismiss', reason: 'false_positive', note: 'internal scanner' }); assert.strictEqual(r.status, 'dismissed', JSON.stringify(r));
    const dismiss = hh.inserted.filter(([t, x]) => x.action === 'dismiss')[0][1]; assert.strictEqual(JSON.parse(dismiss.data).snapshot.alert_count, 4); const h = await get(hh, 'actions'); assert.deepStrictEqual(h.history.map((x) => x.label), ['Started investigation', 'Dismissed']); assert.strictEqual(h.workflow.conclusion.value, 'false_positive');
  } finally { hh.restore(); }
});

// ------------------------------------------------------------------ AI on request
test('asking for an AI analysis is recorded, runs in the background, and a failure to reach the model is recorded at once and shown without breaking the page', async () => {
  const rec = require('../src/routes/recommendations'); const realPost = rec.postJson; const hh = harness(); process.env.AI_ENABLED = 'true';
  try {
    rec.postJson = async () => { const e = new Error('connect ECONNREFUSED 10.9.9.9:8090'); e.code = 'ECONNREFUSED'; throw e; };
    const start = await hh.routes.get('POST /incident/:id/ai/analyze')(req({ params: { id: 'inc-1' } })); assert.strictEqual(start.status, 'running'); await new Promise((r) => setTimeout(r, 50));
    assert.deepStrictEqual(hh.inserted.map(([t, r]) => r.action), ['ai_requested', 'ai_failed']); assert.strictEqual(JSON.parse(hh.inserted[1][1].data).kind, 'unreachable');
    const ai = await get(hh, 'ai'); assert.strictEqual(ai.ai.job.state, 'failed'); assert.match(ai.ai.job.why, /could not be reached/); assert.strictEqual(ai.ai.status, 'none'); assert.strictEqual(ai.header.incident_id, 'inc-1'); assert.ok(!JSON.stringify(ai).includes('10.9.9.9'), 'no internal address leaks');
    const hist = await get(hh, 'actions'); assert.deepStrictEqual(hist.history.map((x) => x.label), ['Requested an AI analysis', 'AI analysis request failed']);
    process.env.AI_ENABLED = 'false'; assert.strictEqual((await hh.routes.get('POST /incident/:id/ai/analyze')(req({ params: { id: 'inc-1' } }))).kind, 'disabled');
  } finally { rec.postJson = realPost; process.env.AI_ENABLED = 'true'; hh.restore(); }
});
test('a successful analysis is shown beside, not inside, the deterministic findings; an unsupported statement in it is withheld', async () => {
  const hh = harness({ analyses: [analysisRow({ claims: [{ text: 'The attack succeeded against web-01.', kind: 'hypothesis', refs: ['E1'] }, { text: 'Failed sign-ins from 203.0.113.5 were recorded.', kind: 'observed', refs: ['E1'] }] })] }); try {
    const d = await get(hh, 'ai'); assert.strictEqual(d.ai.status, 'ok'); assert.deepStrictEqual(d.ai.analysis.claims.map((c) => c.kind), ['observed']); assert.strictEqual(d.ai.withheld.length, 1); assert.match(d.ai.will_send, /not given raw events, credentials/);
    const ov = await get(hh, 'overview'); assert.ok(!JSON.stringify(ov).includes('The attack succeeded'), 'the model\'s words never enter the deterministic overview'); assert.strictEqual(ov.concepts.compromise.state, 'not_established');
  } finally { hh.restore(); }
});

test('no SQL of the investigation route aliases a column to its own name inside an aggregate (found by running it against a real ClickHouse)', () => {
  const src = require('fs').readFileSync(require('path').join(__dirname, '..', 'src', 'routes', 'investigation.js'), 'utf8');
  assert.ok(!/anyLast\((\w+)\) AS \1\b[^;]*HAVING[^;]*anyLast\(\1\)/.test(src));
  assert.ok(!/toString\((\w+)\) AS \1\b/.test(src), 'a timestamp is aliased to another name and mapped afterwards');
});

// ------------------------------------------------------------------ blast radius (src/incident/blast.js, the "blast" section)
const Blast = require('../src/incident/blast');
const bm = (o) => member({ alert_id: 'al-1', at: T(30), ts: T(30), asset_id: 'a1', hostname: 'web-01', user: 'root', src_ip: '203.0.113.5', dst_ip: '10.0.0.1', process: 'sshd', event_ids: ['ev-1'], ...o });
const A1 = { asset_id: 'a1', hostname: 'web-01', ips: ['10.0.0.1'], os: 'Ubuntu 22.04' };
const bb = (o = {}) => Blast.build({ incident: { incident_id: 'inc-1', alert_count: 1 }, members: [bm({})], alerts: [], events: [], assets: [A1], ipOwner: new Map(), eventsWanted: 0, ...o });
const ids = (r, type) => r.nodes.filter((n) => n.type === type).map((n) => n.label).sort();
test('blast radius: every entity is named by a record of the incident, and each edge says which records state it', () => {
  const r = bb(); assert.deepStrictEqual(ids(r, 'host'), ['web-01']); assert.deepStrictEqual(ids(r, 'account'), ['root']); assert.deepStrictEqual(ids(r, 'process'), ['sshd']); assert.deepStrictEqual(ids(r, 'address'), ['203.0.113.5']);
  assert.ok(r.edges.every((e) => e.fact === 'observed' && e.refs.length >= 1 && e.refs[0].kind === 'alert' && e.refs[0].id === 'al-1'), 'only observed edges, each with its source record');
  const host = r.nodes.find((n) => n.type === 'host'); assert.strictEqual(host.role, 'affected'); assert.strictEqual(host.fact, 'observed');
  assert.deepStrictEqual(r.summary.confirmed, { alert: 1, host: 1, account: 1, process: 1, address: 1, service: 0, technique: 1 }); assert.deepStrictEqual(r.summary.inferred, { alert: 0, host: 0, account: 0, process: 0, address: 0, service: 0, technique: 0 });
  assert.strictEqual(r.summary.inferred_edges, 0); assert.ok(r.summary.time_range.first <= r.summary.time_range.last); assert.match(r.note, /does not mean the host was compromised/);
  const inbound = r.edges.find((e) => e.kind === 'connection'); assert.strictEqual(inbound.direction, 'inbound'); assert.match(inbound.direction_basis, /inventory address; the record does not state a direction/);
});
test('blast radius: an address matched to an inventoried host is INFERRED and the host is a connected system, never an affected one', () => {
  const r = bb({ members: [bm({ dst_ip: '10.0.0.9', src_ip: '10.0.0.1' })], ipOwner: new Map([['10.0.0.9', { asset_id: 'a2', hostname: 'db-01' }]]) });
  const db = r.nodes.find((n) => n.label === 'db-01'); assert.strictEqual(db.role, 'connected'); assert.strictEqual(db.fact, 'inferred'); const e = r.edges.find((x) => x.kind === 'inventory_match'); assert.strictEqual(e.fact, 'inferred'); assert.strictEqual(e.refs[0].kind, 'inventory');
  assert.deepStrictEqual(r.summary.confirmed.host, 1); assert.deepStrictEqual(r.summary.inferred.host, 1); assert.strictEqual(r.summary.inferred_edges, 1); assert.ok(Blast.LEGEND.some((l) => l.fact === 'inferred' && /hypothesis, not confirmed impact/.test(l.text)));
  assert.ok(!r.edges.some((x) => x.fact === 'observed' && (x.from === db.id || x.to === db.id) && x.kind !== 'connection'), 'nothing observed says the connected system was reached');
});
test('blast radius: an inventory host that no record names is not in the graph, and the inventory is never proof of impact', () => {
  const r = bb({ assets: [A1, { asset_id: 'a9', hostname: 'payroll-01', ips: ['10.0.0.99'] }, { asset_id: 'a8', hostname: 'unrelated', ips: ['203.0.113.5'] }] });
  assert.deepStrictEqual(ids(r, 'host'), ['web-01']); assert.ok(!r.nodes.some((n) => /payroll|unrelated/.test(n.label)));
});
test('blast radius: process parents, connections with ports, and a shared account name come from event records and are labelled', () => {
  const ev = [{ event_id: 'ev-1', at: T(29), family: 'process', asset_id: 'a1', hostname: 'web-01', user: 'www', process: 'bash', data: JSON.stringify({ pid: 41, ppid: 7, parent_name: 'nginx' }) },
    { event_id: 'ev-2', at: T(28), family: 'network', asset_id: 'a1', hostname: 'web-01', user: 'www', process: 'bash', src_ip: '10.0.0.1', dst_ip: '198.51.100.7', data: JSON.stringify({ direction: 'outbound', dst_port: 4444, proto: 'tcp', pid: 41 }) },
    { event_id: 'ev-3', at: T(27), family: 'log', asset_id: 'a2', hostname: 'db-01', user: 'www', process: 'sshd', data: '{}' }];
  const r = bb({ members: [bm({ user: '' }), bm({ alert_id: 'al-2', asset_id: 'a2', hostname: 'db-01', user: '', process: '', src_ip: '', dst_ip: '' })], events: ev, assets: [A1, { asset_id: 'a2', hostname: 'db-01', ips: [] }] });
  const sp = r.edges.find((e) => e.kind === 'spawned'); assert.strictEqual(r.nodes.find((n) => n.id === sp.from).label, 'nginx'); assert.strictEqual(sp.refs[0].kind, 'event'); assert.strictEqual(sp.fact, 'observed');
  const out = r.edges.find((e) => e.kind === 'connection' && e.direction === 'outbound'); assert.strictEqual(out.direction_basis, 'stated by the record'); assert.match(out.from, /^p:h:a1:bash/);
  assert.deepStrictEqual(ids(r, 'service'), ['4444/tcp']); const www = r.nodes.find((n) => n.label === 'www'); assert.deepStrictEqual(www.on_hosts.sort(), ['db-01', 'web-01']); assert.match(www.note, /does not prove it is one identity/);
  assert.strictEqual(r.sources.find((s) => s.key === 'process').count, 1); assert.strictEqual(r.sources.find((s) => s.key === 'network').count, 1);
});
test('blast radius: no linked entity gives an explanation of the missing telemetry, a sampled incident and missing events are stated, and nothing is invented', () => {
  const none = Blast.build({ incident: { incident_id: 'inc-1', alert_count: 5 }, members: [], alerts: [], events: [], assets: [A1], ipOwner: new Map(), eventsWanted: 0 });
  assert.strictEqual(none.nodes.length, 1); assert.strictEqual(none.edges.length, 0); assert.strictEqual(none.summary.entities, 0); assert.strictEqual(none.summary.time_range, null); assert.match(none.gaps[0].text, /No alert records are stored/);
  const bare = bb({ members: [bm({ asset_id: '', hostname: '', user: '', process: '', src_ip: '', dst_ip: '' })] }); assert.strictEqual(bare.summary.entities, 0); assert.ok(bare.gaps.some((g) => /name no host, account, process or address/.test(g.text)));
  const part = bb({ incident: { incident_id: 'inc-1', alert_count: 9 }, eventsWanted: 3, events: [] }); assert.match(part.sources.find((s) => s.key === 'members').note, /1 of 9 alert records/); assert.strictEqual(part.sources.find((s) => s.key === 'events').state, 'unavailable');
  assert.match(part.sources.find((s) => s.key === 'events').note || part.gaps.map((g) => g.text).join(' '), /3 of 3 linked events could not be found|could not be read/);
  for (const g of bb().gaps) assert.ok(g.field && g.text && g.needs, 'every gap names what is missing and what would show it');
  assert.match(bb().gaps.find((g) => g.field === 'Reach and movement').text, /does not show whether an attacker moved/);
});
test('blast radius: the graph is bounded and keeps the affected hosts', () => {
  const members = Array.from({ length: 100 }, (_, i) => bm({ alert_id: 'al-' + i, src_ip: `198.51.100.${(i % 250) + 1}`, dst_ip: '', user: '', process: '' }));
  const r = bb({ members }); assert.ok(r.nodes.length <= Blast.DEFAULT_LIMIT); assert.ok(r.hidden_nodes > 0); assert.ok(r.nodes.some((n) => n.role === 'affected') && r.nodes.some((n) => n.type === 'incident'));
  const kept = new Set(r.nodes.map((n) => n.id)); assert.ok(r.edges.every((e) => kept.has(e.from) && kept.has(e.to)));
  // nothing is hidden silently: every entity not drawn is listed, the counts add up, and raising the limit shows more of them
  assert.strictEqual(r.hidden.length, r.hidden_nodes); assert.strictEqual(r.nodes.length - 1 + r.hidden_nodes, r.total_entities); assert.ok(r.hidden.every((x) => x.label && x.type_label && x.count >= 1)); assert.ok(!r.hidden.some((x) => kept.has(x.id)));
  const more = bb({ members, limit: 120 }); assert.ok(more.nodes.length > r.nodes.length && more.hidden_nodes < r.hidden_nodes); assert.strictEqual(more.limit, 120); assert.strictEqual(r.summary.confirmed.address, new Set(members.map((m) => m.src_ip)).size, 'the summary counts every entity, drawn or not'); assert.strictEqual(r.summary.entities, r.total_entities); assert.strictEqual(r.summary.drawn_entities, r.nodes.length - 1); const all = bb({ members, limit: 9999 }); assert.strictEqual(all.limit, Blast.MAX_LIMIT); assert.strictEqual(all.hidden_nodes, 0, 'at the maximum limit every entity of this size is drawn');
});
test('blast radius section: same permission as every investigation section, audited, and the answer carries the header, graph, sources and legend', async () => {
  const perms = new Map(); const A = { get: (p, perm) => perms.set('GET ' + p, perm), post: (p, perm) => perms.set('POST ' + p, perm) }; require('../src/routes/investigation')(A, (perm, fn) => [perm, fn]);
  assert.strictEqual(perms.get('GET /incident/:id/:tab'), 'read'); assert.ok(auth.can('viewer', 'read') && !auth.can('viewer', 'respond'), 'a viewer may read the section but not act on it'); assert.strictEqual(perms.get('POST /incident/:id/ai/analyze'), 'ai');
  const hh = harness(); const logged = []; const audit = require('../src/audit'); const realLog = audit.log; audit.log = (r, a, res, d) => { logged.push([a, res, d]); };
  try {
    const d = await get(hh, 'blast'); assert.ok(!d.__status); assert.strictEqual(d.header.incident_id, 'inc-1'); assert.ok(d.nodes.some((n) => n.type === 'incident') && d.edges.length && d.legend.length === 2 && d.sources.length >= 5 && d.summary.time_range);
    assert.deepStrictEqual(ids(d, 'host'), ['web-01']); assert.ok(d.edges.every((e) => e.refs.length), 'no edge without a source record'); assert.ok(logged.some(([a, r, x]) => a === 'incident.investigate' && r === 'inc-1' && x === 'blast'), 'the view is audited');
    assert.ok(!JSON.stringify(d).match(/payroll-01/), 'inventory hosts that no record names are not in the answer');
    hh.data.members = []; hh.data.alerts = []; hh.data.events = []; const empty = await get(hh, 'blast'); assert.strictEqual(empty.summary.entities, 0); assert.ok(empty.gaps.length >= 3);
    assert.strictEqual((await get(hh, 'blast', { params: { id: 'bad id!', tab: 'blast' } })).__status, 400);
  } finally { audit.log = realLog; hh.restore(); }
});
