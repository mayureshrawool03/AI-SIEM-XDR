'use strict';
// Incident investigation (docs/incident-investigation.md): what the stored records say about an incident, WITHOUT a model. Pure: rows in, plain objects out.
//
// Four concepts that are never merged, because telemetry supports them separately:
//   attempt / observation   the detections themselves: something was seen. Always true for an incident.
//   firewall outcome        blocked | allowed | mixed | unknown: ONLY from an action a firewall-type record states. No record means "unknown", never "blocked" or "allowed".
//   compromise assessment   an analyst's recorded conclusion, or indicators present in the evidence, or "not established". Never derived from severity or confidence.
//   severity / risk / confidence   how the system ranks the incident (risk.js). Ordering aids, not outcomes.
// An unavailable value is returned as { value: null, why } so a page can say it is unavailable and why, instead of showing a blank.
const M = require('../recommend/model');
const { mask } = require('../eventfmt');

const J = (v, d) => { if (v && typeof v === 'object') return v; try { return v ? JSON.parse(v) : d; } catch { return d; } };
const BLOCK = /^(drop|dropped|deny|denied|block|blocked|reject|rejected|reset|blackhole|discard|discarded|refused|refuse|timeout|filtered)$/i;
const ALLOW = /^(accept|accepted|allow|allowed|permit|permitted|pass|passed|established|success|open)$/i;
// what a field may be called in the sources this platform reads (first present value wins)
const KEYS = {
  action: ['action', 'fw_action', 'firewall_action', 'event_action', 'act', 'verdict', 'disposition'], signature: ['signature', 'alert_signature', 'signature_name', 'rule_name', 'attack', 'threat', 'ids_signature'],
  proto: ['protocol', 'proto', 'ip_protocol', 'transport'], srcPort: ['src_port', 'srcport', 'source_port', 'sport'], dstPort: ['dst_port', 'dstport', 'dest_port', 'destination_port', 'dport'],
  direction: ['direction', 'dir', 'traffic_direction'], src: ['src_ip', 'srcip', 'source_ip', 'sourceip', 'client_ip'], dst: ['dst_ip', 'dstip', 'dest_ip', 'destination_ip'],
};
const LEVELS = ['fields', 'data', 'win', 'system', 'eventdata', 'network', 'event'];

/** first present value of any of the key names, at the top level or one level down (lowercased key match) */
function pick(obj, names) {
  if (!obj || typeof obj !== 'object') return '';
  const find = (o) => { const low = {}; for (const k of Object.keys(o)) low[k.toLowerCase()] = o[k]; for (const n of names) { const v = low[n]; if (v !== undefined && v !== null && typeof v !== 'object' && String(v).trim() !== '') return String(v).trim(); } return ''; };
  const top = find(obj); if (top) return top;
  for (const lv of LEVELS) { const sub = obj[lv]; if (sub && typeof sub === 'object' && !Array.isArray(sub)) { const v = find(sub); if (v) return v; } }
  return '';
}
const clipText = (s, n) => mask(String(s || '')).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f<>]/g, ' ').slice(0, n);
const privateIp = (ip) => /^(10\.|127\.|192\.168\.|169\.254\.)/.test(ip) || /^172\.(1[6-9]|2\d|3[01])\./.test(ip) || /^(fc|fd)[0-9a-f]{2}:/i.test(ip) || ip === '::1';
const isIp = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) || /^[0-9a-f:]+:[0-9a-f:]+$/i.test(s);

/** a firewall-type action word -> blocked | allowed | '' */
const actionClass = (a) => (BLOCK.test(String(a).trim()) ? 'blocked' : ALLOW.test(String(a).trim()) ? 'allowed' : '');

/** one alert or event -> the network facts it records. alert: { alert_id, ts, src_ip, dst_ip, context, groups, rule_id, description }; event: { event_id, ts, src_ip, dst_ip, data, family, message } */
function factsOf(rec, kind) {
  const doc = kind === 'alert' ? J(rec.context, {}) : J(rec.data, {}); const flat = kind === 'alert' ? { ...(doc.fields || {}), ...doc } : doc;
  const action = pick(flat, KEYS.action); const cls = actionClass(action);
  return { kind, id: kind === 'alert' ? rec.alert_id : rec.event_id, ts: M.iso(rec.ts), src: rec.src_ip || pick(flat, KEYS.src) || '', dst: rec.dst_ip || pick(flat, KEYS.dst) || '', srcPort: pick(flat, KEYS.srcPort), dstPort: pick(flat, KEYS.dstPort),
    proto: pick(flat, KEYS.proto).toLowerCase(), action: clipText(action, 40), action_class: cls, direction: pick(flat, KEYS.direction).toLowerCase(), signature: clipText(pick(flat, KEYS.signature), 160) };
}

function directionOf(src, dst, recorded) {
  if (/^(in|inbound|ingress|incoming)$/.test(recorded || '')) return { value: 'inbound', basis: 'recorded by the source record' };
  if (/^(out|outbound|egress|outgoing)$/.test(recorded || '')) return { value: 'outbound', basis: 'recorded by the source record' };
  if (!src || !dst) return { value: null, why: !src && !dst ? 'No source or destination address is recorded.' : !src ? 'No source address is recorded.' : 'No destination address is recorded.' };
  const ps = privateIp(src); const pd = privateIp(dst);
  return { value: !ps && pd ? 'inbound' : ps && !pd ? 'outbound' : ps && pd ? 'internal' : 'external to external', basis: 'inferred from the address ranges (private or public); the records do not state a direction' };
}

/** the whole network picture of an incident: top source / destination, flows, firewall actions and signature, each with its evidence and with unavailable values explained.
 *  in: { alerts, events, members, ipOwner: Map(ip -> {asset_id, hostname}) } */
function networkOf(inp) {
  const recs = [...inp.alerts.map((a) => factsOf(a, 'alert')), ...inp.events.map((e) => factsOf(e, 'event'))];
  const flows = new Map();
  for (const r of recs) {
    if (!r.src && !r.dst) continue;
    const k = [r.src, r.dst, r.dstPort, r.proto].join('|'); const f = flows.get(k) || { src: r.src, dst: r.dst, dst_port: r.dstPort, proto: r.proto, count: 0, first: '', last: '', actions: { blocked: 0, allowed: 0, unrecorded: 0 }, action_words: new Set(), refs: [], from_alert: 0, from_event: 0 };
    f.count++; if (!f.first || r.ts < f.first) f.first = r.ts; if (!f.last || r.ts > f.last) f.last = r.ts;
    if (r.action_class) f.actions[r.action_class]++; else f.actions.unrecorded++; if (r.action) f.action_words.add(r.action);
    if (f.refs.length < 8) f.refs.push({ kind: r.kind, id: r.id }); r.kind === 'alert' ? f.from_alert++ : f.from_event++; flows.set(k, f);
  }
  const list = [...flows.values()].map((f) => ({ ...f, action_words: [...f.action_words], src_owner: (inp.ipOwner.get(f.src) || {}).hostname || '', dst_owner: (inp.ipOwner.get(f.dst) || {}).hostname || '',
    direction: directionOf(f.src, f.dst, '').value })).sort((a, b) => b.count - a.count || String(b.last).localeCompare(String(a.last)));
  const top = (key) => { const m = new Map(); for (const f of list) if (f[key]) m.set(f[key], (m.get(f[key]) || 0) + f.count); return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([value, count]) => ({ value, count })); };
  const sources = top('src'); const dests = top('dst');
  const recDir = recs.map((r) => r.direction).find(Boolean) || '';
  const sig = recs.find((r) => r.signature);
  const act = { blocked: recs.filter((r) => r.action_class === 'blocked'), allowed: recs.filter((r) => r.action_class === 'allowed') };
  const unmapped = recs.filter((r) => r.action && !r.action_class);
  return { flows: list.slice(0, 100), flows_total: list.length, sources, destinations: dests, records: recs.length,
    source: sources.length ? { value: sources[0].value, more: sources.length - 1, owner: (inp.ipOwner.get(sources[0].value) || {}).hostname || '' } : { value: null, why: 'No source address is recorded on any linked alert or event.' },
    destination: dests.length ? { value: dests[0].value, more: dests.length - 1, owner: (inp.ipOwner.get(dests[0].value) || {}).hostname || '' } : { value: null, why: 'No destination address is recorded on any linked alert or event.' },
    direction: directionOf(sources[0] && sources[0].value, dests[0] && dests[0].value, recDir),
    signature: sig ? { value: sig.signature, basis: `the ${sig.kind} record ${sig.id} states it` } : { value: null, why: 'No linked record carries a signature field. The detection rule names are listed under detections.' },
    ports: [...new Set(list.map((f) => f.dst_port).filter(Boolean))].slice(0, 12),
    firewall: firewallOf(act, unmapped, recs.length), action_records: { blocked: act.blocked.map((r) => ({ kind: r.kind, id: r.id, ts: r.ts, action: r.action })).slice(0, 20), allowed: act.allowed.map((r) => ({ kind: r.kind, id: r.id, ts: r.ts, action: r.action })).slice(0, 20) } };
}

/** blocked / allowed / mixed / unknown from the actions the records state. Unknown is a result: it is never turned into either. */
function firewallOf(act, unmapped, total) {
  const b = act.blocked.length; const a = act.allowed.length;
  const state = b && a ? 'mixed' : b ? 'blocked' : a ? 'allowed' : 'unknown';
  const text = { blocked: `${b} linked record${b === 1 ? '' : 's'} state a block or drop. Nothing states that any of this traffic was allowed.`, allowed: `${a} linked record${a === 1 ? '' : 's'} state the traffic was allowed or accepted. This says the traffic passed the firewall; it does not say what it did afterwards.`,
    mixed: `${b} record${b === 1 ? '' : 's'} state a block and ${a} state an allow: some of this traffic was blocked and some passed.`,
    unknown: total ? `No linked record states a firewall action${unmapped.length ? ` (${unmapped.length} carry an action word this page does not classify: ${[...new Set(unmapped.map((r) => r.action))].slice(0, 3).join(', ')})` : ''}, so it is not known whether the traffic was blocked or allowed.` : 'No alert or event is linked, so no firewall action can be known.' }[state];
  return { state, blocked: b, allowed: a, text };
}

// ------------------------------------------------------------------ detections: what each one is, and how it matched
const SIGNATURE_GROUPS = new Set(['ids', 'ips', 'suricata', 'attack', 'web_scan', 'sql_injection', 'xss', 'web_attack', 'rootcheck', 'malware', 'exploit_attempt']);
const KIND = {
  rule: ['Rule-based', 'A fixed rule matched the event (a condition on the log text and fields). It says the condition was met, not that the activity is malicious.'],
  signature: ['Signature-based', 'A fixed rule that matches a known attack pattern or indicator. A known pattern can also appear in harmless traffic.'],
  behavioral: ['Behavioral', 'Compared with the same account or host\'s own history (UEBA baselines). It says the behaviour is unusual for that entity, not that it is an attack.'],
  statistical: ['Statistical + model', 'A statistical comparison with the host\'s own history, then a language-model judgement (AI detector). A hypothesis, never a verdict.'],
};
const MODEL_TYPE = { rule: 'fixed rule', signature: 'fixed rule matching a known pattern or indicator', behavioral: 'statistical baseline of the entity\'s own history', statistical: 'statistical comparison, then a local language model' };
function detectionKind(source, groups) {
  const g = new Set((groups || []).map((x) => String(x).toLowerCase()));
  if (source === 'ueba') return 'behavioral'; if (source === 'ai-detector') return 'statistical'; if (source === 'ioc') return 'signature';
  if ([...g].some((x) => SIGNATURE_GROUPS.has(x))) return 'signature';
  return 'rule';
}
/** the match threshold a Wazuh frequency rule recorded in its alert context ("N events within S seconds"), or null */
function thresholdOf(context) {
  const c = J(context, {}); const chain = Array.isArray(c.matched) ? c.matched : [];
  for (const m of chain) { const k = m && m.correlation; if (k && Number(k.frequency) > 0) return { frequency: Number(k.frequency), timeframe_s: Number(k.timeframe_s) || 0, same: k.same || [], text: `${k.frequency} matching events within ${k.timeframe_s || '?'} seconds${(k.same || []).length ? ' with the same ' + k.same.join(', ') : ''}` }; }
  return chain.length ? { single: true, text: 'a single matching event (the rule has no frequency threshold)' } : null;
}

/** one row per detection (rule): severity, risk points, name, match count, kind and threshold, first/last observed. timeline: the engine's grouped lines (full counts); alerts: stored alerts (groups, context) */
function detectionRows(members, alerts, timeline) {
  const byAlert = new Map(alerts.map((a) => [a.alert_id, a])); const rows = new Map();
  for (const m of members) {
    const al = byAlert.get(m.alert_id) || {}; const r = rows.get(m.rule_id) || { rule_id: m.rule_id, name: m.description, level: 0, source: m.source, groups: new Set(), sample: 0, first: '', last: '', alert_ids: [], threshold: null, tactics: new Set(), mitre: new Set() };
    r.level = Math.max(r.level, Number(m.level)); r.sample++; for (const g of al.groups || []) r.groups.add(g); r.threshold = (r.threshold && !r.threshold.single) ? r.threshold : (thresholdOf(al.context) || r.threshold);
    const t = M.iso(m.ts); if (!r.first || t < r.first) r.first = t; if (!r.last || t > r.last) r.last = t; if (r.alert_ids.length < 10) r.alert_ids.push(m.alert_id);
    for (const t2 of m.mitre_tactics || []) r.tactics.add(t2); for (const t3 of m.mitre_ids || []) r.mitre.add(t3); rows.set(m.rule_id, r);
  }
  const counts = new Map(); for (const g of timeline || []) counts.set(g.rule_id, (counts.get(g.rule_id) || 0) + Number(g.count || 1));
  return [...rows.values()].map((r) => { const kind = detectionKind(r.source, [...r.groups]); return { rule_id: r.rule_id, name: r.name, level: r.level, severity_band: bandOf(r.level), risk_points: r.level * 5,
    matches: counts.get(r.rule_id) || r.sample, counted_from: counts.has(r.rule_id) ? 'all alerts of the incident' : 'the stored sample of alerts', kind, kind_label: KIND[kind][0], kind_explanation: KIND[kind][1],
    threshold: r.threshold ? r.threshold.text : null, threshold_known: !!r.threshold, model_type: MODEL_TYPE[kind], source: r.source, first_observed: r.first, last_observed: r.last, alert_ids: r.alert_ids, tactics: [...r.tactics], mitre_ids: [...r.mitre] }; })
    .sort((a, b) => b.level - a.level || b.matches - a.matches);
}
const bandOf = (l) => (l >= 13 ? 'critical' : l >= 10 ? 'high' : l >= 7 ? 'medium' : 'low');

// ------------------------------------------------------------------ compromise: an analyst's conclusion, or indicators, or not established
const POST = new Set(['execution', 'persistence', 'privilege-escalation', 'defense-evasion', 'command-and-control', 'exfiltration', 'impact', 'lateral-movement', 'collection']);
/** indicators in the evidence that an attack may have progressed beyond an attempt. They are leads, never a conclusion. */
function indicatorsOf(inp) {
  const out = []; const alerts = inp.alerts; const failed = alerts.filter((a) => (a.groups || []).some((g) => /authentication_fail|invalid_login|login_fail/i.test(g)));
  const ok = alerts.filter((a) => (a.groups || []).some((g) => /authentication_success|login_success|logon_success/i.test(g)));
  for (const s of ok) { const prior = failed.find((f) => f.asset_id === s.asset_id && (f.src_ip || '') === (s.src_ip || '') && M.iso(f.ts) <= M.iso(s.ts)); if (prior) out.push({ key: 'success_after_failures', text: `A successful sign-in (alert ${s.alert_id}) follows failed sign-ins from the same address on the same host (alert ${prior.alert_id}). It can be a guess that worked or an ordinary typo.`, refs: [{ kind: 'alert', id: s.alert_id }, { kind: 'alert', id: prior.alert_id }] }); }
  const allowed = (inp.network && inp.network.firewall.allowed) || 0; if (allowed) out.push({ key: 'traffic_allowed', text: `${allowed} linked record${allowed === 1 ? '' : 's'} state the traffic was allowed. The traffic reached its destination; what it did there is not recorded.`, refs: (inp.network.action_records.allowed || []).slice(0, 3).map((r) => ({ kind: r.kind, id: r.id })) });
  const post = (inp.members || []).filter((m) => (m.mitre_tactics || []).some((t) => POST.has(String(t).toLowerCase().replace(/[\s_]+/g, '-'))));
  if (post.length) out.push({ key: 'post_access_tactics', text: `${post.length} detection${post.length === 1 ? ' maps' : 's map'} to a stage after initial access (${[...new Set(post.flatMap((m) => m.mitre_tactics))].slice(0, 3).join(', ')}). The mapping comes from the rule, not from confirmed activity.`, refs: post.slice(0, 3).map((m) => ({ kind: 'alert', id: m.alert_id })) });
  return out;
}
/** conclusion: the analyst's newest recorded conclusion (or null). Returns the assessment with what can and cannot be concluded. */
function compromiseOf(conclusion, indicators) {
  const cannot = ['Severity, risk and confidence rank the incident for review. They are not evidence that anything was compromised.', 'Alerts show detections and attempts; a detection does not show that an attack succeeded.'];
  if (conclusion && conclusion.value === 'attack_confirmed') return { state: 'confirmed_by_analyst', label: 'Attack confirmed by an analyst', by: conclusion.by, ts: conclusion.ts, note: conclusion.note, indicators, cannot_conclude: ['This is the recorded conclusion of a person. The platform did not verify it.'] };
  if (conclusion && ['benign', 'false_positive'].includes(conclusion.value)) return { state: 'ruled_out_by_analyst', label: conclusion.value === 'benign' ? 'Judged benign by an analyst' : 'Recorded as a false positive by an analyst', by: conclusion.by, ts: conclusion.ts, note: conclusion.note, indicators, cannot_conclude: ['This is the recorded conclusion of a person. The platform did not verify it.'] };
  if (conclusion && conclusion.value === 'suspicious') return { state: 'indicators_present', label: 'Marked suspicious by an analyst (not confirmed)', by: conclusion.by, ts: conclusion.ts, note: conclusion.note, indicators, cannot_conclude: cannot };
  return indicators.length ? { state: 'indicators_present', label: 'Indicators present: not established', indicators, cannot_conclude: cannot }
    : { state: 'not_established', label: 'Not established: no indicator in the linked evidence', indicators: [], cannot_conclude: [...cannot, 'No indicator in the linked evidence is not proof that nothing happened: missing telemetry is listed under the gaps.'] };
}

module.exports = { pick, factsOf, networkOf, firewallOf, directionOf, detectionRows, detectionKind, thresholdOf, indicatorsOf, compromiseOf, actionClass, privateIp, isIp, clipText, KIND, bandOf, J };
