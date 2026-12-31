'use strict';
// Server Configuration Risk (docs/config-risk.md). A configuration RISK ASSESSMENT from stored evidence; nothing here changes a system, and no model sets a score.
//   GET  /config-risk                 fleet summary, hosts and findings (filters: severity, category, host, environment, status, kind, level, q, demo) + checks that could not run
//   GET  /config-risk/host?asset=     one host: score, how it was calculated, coverage, findings
//   GET  /config-risk/finding?id=     one finding: evidence, limitations, official documentation, deterministic advice, saved AI draft
//   POST /config-risk/finding/ai      (permission `ai`) optional AI explanation grounded in the finding's evidence and documentation metadata
//   GET  /config-risk/finding/ai-job  whether it has finished
// Authorization: every route needs a signed-in user (`read`); the AI draft needs `ai`. The repository has no tenant concept, so there is no tenant boundary to enforce beyond the roles.
const auth = require('../auth');
const G = require('../guidance');
const C = require('../cfgrisk/collect');
const model = require('../cfgrisk/model');
const { loadFinding, subjectOf } = require('../cfgrisk/ai');
const W = require('../configcheck/workflow');
const { attach } = require('../verify/attach');

const FID = /^CRK-[0-9a-f]{20}$/;
const notFound = { __status: 404, error: 'this finding does not exist in the current evidence (it may be fixed, or its evidence may have changed)' };
const subject = (id) => 'cfgrisk:' + id;
const SEVS = ['critical', 'high', 'medium', 'low'];
const str = (v, n = 100) => String(v === undefined ? '' : v).slice(0, n);
const pick = (v, allowed) => (allowed.includes(v) ? v : '');

/** pure: the request's filters applied to a computed assessment */
function filter(a, q) {
  const sev = pick(str(q.severity, 10), SEVS); const cat = pick(str(q.category, 30), Object.keys(model.CATEGORIES)); const kind = pick(str(q.kind, 20), Object.keys(model.KINDS)); const level = pick(str(q.level, 10), [...model.LEVELS, 'unknown']);
  const env = str(q.environment, 20); const host = str(q.host, 200); const status = pick(str(q.status, 20), Object.keys(model.STATUS)); const text = str(q.q, 100).toLowerCase();
  const hostOk = (x) => (!host || x.asset_id === host) && (!env || x.environment === env);
  const hosts = a.hosts.filter((h) => hostOk(h) && (!level || h.level === level) && (!text || `${h.host} ${h.os}`.toLowerCase().includes(text)));
  const ids = new Set(a.hosts.filter(hostOk).map((h) => h.asset_id));
  const f = (x) => ids.has(x.asset_id) && (!sev || x.severity === sev) && (!cat || x.category === cat) && (!kind || x.kind === kind) && (!status || x.status === status)
    && (!text || `${x.title} ${x.host} ${x.check_id} ${x.observed}`.toLowerCase().includes(text));
  return { hosts, findings: a.findings.filter((x) => (!status || status === 'open') && f(x)), not_run: a.not_run.filter((x) => (!status || status !== 'open') && f(x)) };
}
const brief = (f) => ({ id: f.id, host: f.host, asset_id: f.asset_id, category: f.category, category_label: model.CATEGORIES[f.category].label, kind: f.kind, kind_label: model.KINDS[f.kind], status: f.status, status_label: model.STATUS[f.status][0], severity: f.severity,
  title: f.title, check_id: f.check_id, observed: f.observed, expected: f.expected, evidence_source: f.evidence_source, last_checked: f.last_checked, confidence: f.confidence.level, exploit_known: !!f.exploit_known, points: f.counts ? model.pointsOf(f).points : 0, environment: f.environment, criticality: f.criticality });

async function compute(req) { return C.read({ demo: pick(str(req.query.demo, 6), ['hide', 'only']) }); }
module.exports = (app, h) => {
  app.get('/config-risk', ...h('read', async (req) => {
    const a = await compute(req); const x = filter(a, req.query);
    const lim = Math.min(Math.max(parseInt(req.query.limit || '100', 10) || 100, 1), 500); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    const top = new Map(a.findings.map((f) => [f.id, f]));
    return { method: a.method, fleet: { ...a.fleet, top_findings: a.fleet.top_findings.map((id) => brief(top.get(id))) }, hosts: x.hosts.slice(0, 1000), hosts_total: x.hosts.length,
      findings: x.findings.slice(off, off + lim).map(brief), total: x.findings.length, limit: lim, offset: off, not_run: x.not_run.slice(0, 200).map(brief), not_run_total: x.not_run.length,
      environments: [...new Set(a.hosts.map((y) => y.environment).filter(Boolean))].sort(), categories: Object.entries(model.CATEGORIES).map(([id, c]) => ({ id, label: c.label, source: c.source })), kinds: model.KINDS, statuses: Object.fromEntries(Object.entries(model.STATUS).map(([k, v]) => [k, { label: v[0], help: v[1] }])),
      not_collected: a.not_collected, sources: a.sources, notes: a.notes, generated: a.generated };
  }));

  app.get('/config-risk/host', ...h('read', async (req) => {
    const asset = str(req.query.asset, 200); const a = await compute(req); const host = a.hosts.find((x) => x.asset_id === asset); if (!host) return { __status: 404, error: 'this host is not in the inventory' };
    return { method: a.method, host, findings: a.findings.filter((f) => f.asset_id === asset).map(brief), not_run: a.not_run.filter((f) => f.asset_id === asset).map(brief), notes: a.notes, generated: a.generated };
  }));

  app.get('/config-risk/finding', ...h('read', async (req) => {
    const id = str(req.query.id, 40); if (!FID.test(id)) return notFound;
    const a = await compute(req); const x = await loadFinding(a, id); if (!x) return notFound;
    const links = [{ label: `Host ${x.f.host}`, href: `#/assets?asset=${encodeURIComponent(x.f.asset_id)}` }, x.f.config_finding_id ? { label: 'Configuration Assessment (plan, official sources, step marks)', href: `#/sca?finding=${x.f.config_finding_id}` } : null,
      x.f.category === 'exposed_services' && x.f.port ? { label: `Port ${x.f.port} on the Ports page`, href: `#/ports?port=${x.f.port}` } : null, x.f.category === 'updates' ? { label: 'Vulnerabilities of this host', href: `#/vulnerabilities?q=${encodeURIComponent(x.f.observed.split(' ')[0])}` } : null].filter(Boolean);
    return { finding: { ...brief(x.f), exploitability: x.f.exploitability, confidence_text: x.f.confidence.text, limitations: x.f.confidence.limitations, cves: x.f.cves || [], fixed_version: x.f.fixed_version || '', setting: x.f.setting || '', policy_rule: x.f.policy_rule || '', also_reported_by: x.f.also_reported_by || [],
      first_seen: x.f.first_seen || '', os: x.host.os || '', host_score: x.f.host_score === undefined ? null : x.f.host_score, contribution: x.f.counts ? model.pointsOf(x.f) : null },
      advice: model.adviceFor(x.f, x.fam), docs: x.docs, facts: x.facts, unknown: x.unknown, links, method: a.method,
      sources: x.src.described, ...attach(await G.view(subject(id), x.evidence, req), x.src),
      can: { ai: auth.can(req.user.role, 'ai'), triage: auth.can(req.user.role, 'triage') }, generated: a.generated };
  }));

  app.post('/config-risk/finding/ai', ...h('ai', async (req) => {
    const id = str((req.body || {}).id, 40); if (!FID.test(id)) return notFound;
    const a = await compute(req); const x = await loadFinding(a, id); if (!x) return notFound;
    return G.start(req, subject(id), 'configuration', x.evidence, a.hosts.map((y) => y.host).filter(Boolean));
  }));
  // retrieving the registered official pages of this finding (off unless GUIDANCE_SOURCE_FETCH=true; only fixed page addresses leave this system; audited as guidance.sources)
  app.post('/config-risk/finding/sources', ...h('triage', async (req) => {
    const id = str((req.body || {}).id, 40); if (!FID.test(id)) return notFound;
    const a = await compute(req); const x = await loadFinding(a, id); if (!x) return notFound;
    return W.retrieve(req, subjectOf(id), x.src.wanted.map((w) => w.url));
  }));
  app.post('/config-risk/finding/ai-cancel', ...h('ai', async (req) => { const id = str((req.body || {}).id, 40); return FID.test(id) ? G.cancel(req, subject(id)) : notFound; }));
  app.get('/config-risk/finding/ai-job', ...h('read', async (req) => { const id = str(req.query.id, 40); return FID.test(id) ? G.job(subject(id), req) : notFound; }));
};
module.exports.filter = filter;
module.exports.brief = brief;
