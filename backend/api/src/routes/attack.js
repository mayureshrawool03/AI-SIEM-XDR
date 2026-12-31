'use strict';
// MITRE ATT&CK mapping and coverage (docs/mitre-attack.md). Read-only. The charts of the page keep using GET /mitre (modules.js).
//   GET /attack?range=&asset=&demo=          observed techniques and sub-techniques with severity, confidence, hosts and sources; unmapped records; data read
//   GET /attack/technique?id=T1110&...       one technique: every record behind it with the reason for the mapping, and the detections that cover it
//   GET /attack/coverage?range=&asset=       every technique of the bundled map with its coverage state
const A = require('../attack/model');
const C = require('../attack/collect');
const M = require('../recommend/model');
const ch = require('../ch');
const { wazuhRulesState } = require('../ruleswitch');

// switched-off rules are not detections
const rules = () => (wazuhRulesState().state === 'off' ? [] : require('./modules').wazuhRules());
// neither is a built-in rule a person switched off on the Rules page (migration 026). If that cannot be read (no migration), nothing was switched off
async function activeRules() {
  const all = rules(); if (!all.length) return all;
  let off = [];
  try { off = await ch.query("SELECT rule_uid, status FROM siem.detection_rules WHERE kind = 'vendored' ORDER BY revision DESC, ts DESC LIMIT 1 BY rule_uid"); } catch { return all; }
  const gone = new Set((off || []).filter((x) => x.status === 'disabled').map((x) => String(x.rule_uid).split(':')[1]));
  return gone.size ? all.filter((r) => !gone.has(r.id)) : all;
}
const minLevel = () => Math.max(0, parseInt(process.env.ALERT_MIN_LEVEL || '3', 10) || 3);
const scope = (req) => ({ range: String(req.query.range || '7d'), asset: String(req.query.asset || '').slice(0, 200), demo: ['hide', 'only'].includes(req.query.demo) ? req.query.demo : '' });
const order = (a, b) => (a.severity ? M.rankSev(a.severity) : 9) - (b.severity ? M.rankSev(b.severity) : 9) || b.open - a.open || b.hosts.length - a.hosts.length || a.id.localeCompare(b.id);
const summaries = (data) => [...data.byTechnique].map(([id, items]) => A.summarise(id, items)).sort(order);

module.exports = (app, h) => {
  app.get('/attack', ...h('read', async (req) => {
    const s = scope(req); const data = await C.get(s.range, s.asset, s.demo, req.query.fresh === '1');
    const list = summaries(data).filter((t) => t.observed);
    const responseOnly = summaries(data).filter((t) => !t.observed).map((t) => ({ id: t.id, name: t.name }));
    return { attack: A.version(), range: data.range, asset: data.asset, generated: data.generated, techniques: list, response_only: responseOnly,
      totals: { techniques: list.filter((t) => !t.sub).length, sub_techniques: list.filter((t) => t.sub).length, tactics: new Set(list.flatMap((t) => t.tactics)).size, hosts: new Set(list.flatMap((t) => t.hosts.map((x) => x.id || x.name))).size, unmapped: data.unmapped.length },
      unmapped: data.unmapped.filter((u) => u.status !== 'false_positive').sort((a, b) => (a.severity ? M.rankSev(a.severity) : 9) - (b.severity ? M.rankSev(b.severity) : 9) || b.count - a.count).slice(0, 200), coverage: data.coverage };
  }));
  app.get('/attack/technique', ...h('read', async (req) => {
    const id = String(req.query.id || ''); if (!A.ID.test(id)) return { __status: 400, error: 'id must be an ATT&CK technique id such as T1110 or T1059.001' };
    const s = scope(req); const data = await C.get(s.range, s.asset, s.demo, req.query.fresh === '1');
    const items = (data.byTechnique.get(id) || []).slice().sort((a, b) => Number(b.open) - Number(a.open) || b.last_ts.localeCompare(a.last_ts));
    const children = summaries(data).filter((t) => t.parent === id);
    const detections = A.detectionsByTechnique(await activeRules(), minLevel()).get(id) || [];
    const t = await C.telemetry(data.p, s.asset); const summary = A.summarise(id, items);
    return { attack: A.version(), range: data.range, asset: data.asset, technique: summary, coverage_state: A.coverageState(summary.observed, detections, t), coverage_labels: A.COVERAGE,
      evidence: items.slice(0, 500), evidence_total: items.length, sub_techniques: children,
      detections: detections.slice(0, 100).map((d) => ({ ...d, telemetry: d.telemetry.map((k) => ({ key: k, state: k === A.GENERIC ? 'unconfirmed' : (t[k] || {}).state || 'unavailable' })) })), detections_total: detections.length, wazuh_rules: wazuhRulesState(), coverage: data.coverage };
  }));
  app.get('/attack/coverage', ...h('read', async (req) => {
    const s = scope(req); const data = await C.get(s.range, s.asset, s.demo, req.query.fresh === '1');
    const t = await C.telemetry(data.p, s.asset); const by = A.detectionsByTechnique(await activeRules(), minLevel()); const map = A.techniques();
    const observed = new Set(summaries(data).filter((x) => x.observed).map((x) => x.id));
    const ids = [...new Set([...Object.keys(map), ...by.keys(), ...observed])].sort();
    const list = ids.map((id) => { const d = by.get(id) || []; const x = A.describe(id); return { id, name: x.name, known: x.known, sub: x.sub, parent: x.parent, tactics: x.tactics, state: A.coverageState(observed.has(id), d, t), detections: d.length }; });
    const totals = Object.fromEntries(Object.keys(A.COVERAGE).map((k) => [k, list.filter((x) => x.state === k).length]));
    const alertsRead = (data.coverage.find((c) => c.key === 'alerts') || {}).state;
    const wz = wazuhRulesState();
    return { attack: A.version(), range: data.range, asset: data.asset, states: A.COVERAGE, totals, techniques: list, telemetry: t, data: data.coverage, wazuh_rules: wz,
      limits: ['A detection covers only some ways of carrying out a technique.', 'Rules written or imported on the Rules page are not counted in this coverage view.', wz.note, ...(alertsRead === 'unavailable' ? ['Alerts could not be read, so "observed" is incomplete.'] : []), ...(wz.state === 'off' || rules().length ? [] : ['The Wazuh rule catalog is not available to the API, so only platform and UEBA detections are counted.'])] };
  }));
};
