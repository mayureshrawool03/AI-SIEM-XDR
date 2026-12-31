'use strict';
// Configuration findings with a remediation plan (docs/configuration-assessment.md). Nothing here changes a system.
//   GET  /config/findings                  findings with their state, platform coverage and hosts that sent no scan
//   GET  /config/finding?id=CFG-…          one finding: evidence, plan, official sources, step marks, saved AI guidance
//   POST /config/finding/sources           (triage) retrieve the official pages of this finding      POST /config/finding/step | feedback   (triage)
//   POST /config/finding/ai                (ai) optional AI guidance                                   GET /config/finding/ai-job?id=…
const ch = require('../ch');
const auth = require('../auth');
const G = require('../guidance');
const F = require('../configcheck/findings');
const P = require('../configcheck/playbooks');
const R = require('../configcheck/retrieve');
const W = require('../configcheck/workflow');
const { LINK } = require('../recommend/model');
const V = require('../verify/docverify');
const { attach } = require('../verify/attach');

const ID = /^CFG-[0-9a-f]{20}$/;
const notFound = { __status: 404, error: 'this configuration finding does not exist (it may have aged out of retention)' };
const subject = (id) => 'cfg:' + id;
const PLATFORMS = ['server', 'linux', 'windows', 'docker', 'kubernetes'];

/** -> everything about one finding, and the evidence a model may be given */
async function one(id) {
  if (!ID.test(id)) return null;
  const all = await F.load(); const f = all.findings.find((x) => x.id === id); if (!f) return null;
  const pb = P.playbook(f.platform, f.check_id); const wanted = P.wantedSources(pb);
  const described = R.describe(wanted, await R.cached(wanted.map((w) => w.url)));
  const facts = F.factsOf(f); const unknown = F.unknownOf(f, pb);
  if (!wanted.length) unknown.push('No official source is registered for this check: its guidance is general.');
  const plan = P.plan(f, pb, described);
  const evidence = G.evidenceOf(`${f.platform_label} configuration finding ${f.check_id}`, [...facts, ...W.excerptFacts(described)], unknown);
  return { f, facts, unknown, plan, described, wanted, evidence, notes: all.notes };
}

module.exports = (app, h) => {
  app.get('/config/findings', ...h('read', async (req) => {
    const all = await F.load(); const platform = PLATFORMS.includes(req.query.platform) ? req.query.platform : ''; const state = Object.prototype.hasOwnProperty.call(F.STATES, req.query.state) ? req.query.state : '';
    const q = String(req.query.q || '').trim().toLowerCase().slice(0, 100); const sev = String(req.query.severity || ''); const check = String(req.query.check || '').slice(0, 40); const asset = String(req.query.asset || '').slice(0, 200);
    const scoped = all.findings.filter((x) => (!platform || (platform === 'server' ? x.scope === 'server' : x.platform === platform)) && (!sev || x.severity === sev) && (!check || x.check_id === check) && (!asset || x.asset_id === asset)
      && (!q || [x.check_id, x.title, x.resource.name, x.host, x.resource.cluster].join(' ').toLowerCase().includes(q)));
    const rows = scoped.filter((x) => !state || x.state === state);
    const lim = Math.min(Math.max(parseInt(req.query.limit || '100', 10) || 100, 1), 500); const off = Math.max(parseInt(req.query.offset || '0', 10) || 0, 0);
    return { rows: rows.slice(off, off + lim), total: rows.length, limit: lim, offset: off, counts: Object.fromEntries(Object.keys(F.STATES).map((s) => [s, scoped.filter((x) => x.state === s).length])),
      states: Object.fromEntries(Object.entries(F.STATES).map(([k, v]) => [k, { label: v[0], help: v[1] }])), coverage: all.coverage, notes: all.notes, generated: new Date().toISOString() };
  }));

  app.get('/config/finding', ...h('read', async (req) => {
    const x = await one(String(req.query.id || '')); if (!x) return notFound;
    const links = [x.f.asset_id && x.f.host ? { label: `Asset ${x.f.host}`, href: LINK.host(x.f.asset_id) } : null,
      { label: 'Stored scan records of this check', href: `#/discover?index=events&range=30d&q=${encodeURIComponent(x.f.scope === 'server' ? 'family:"inventory.config"' : x.f.scope === 'container' ? 'family:"container.config"' : 'family:"k8s.inventory"')}` }].filter(Boolean);
    return { finding: x.f, facts: x.facts, unknown: x.unknown, plan: x.plan, sources: x.described, links, notes: x.notes, progress: await W.progress(subject(x.f.id)), ...attach(await G.view(subject(x.f.id), x.evidence, req), { finding: { check_id: x.f.check_id, platform: x.f.platform, os_family: x.f.platform, os: x.f.os }, pb: P.playbook(x.f.platform, x.f.check_id), described: R.describe(x.wanted, await R.cached(x.wanted.map((w) => w.url)), Date.now(), [V.hostProduct(x.f.os)].filter(Boolean)) }),
      can: { ai: auth.can(req.user.role, 'ai'), triage: auth.can(req.user.role, 'triage') }, generated: new Date().toISOString() };
  }));

  const withFinding = (fn) => async (req) => { const x = await one(String((req.body || {}).id || '')); return x ? fn(req, x) : notFound; };
  app.post('/config/finding/sources', ...h('triage', withFinding((req, x) => W.retrieve(req, subject(x.f.id), x.wanted.map((w) => w.url)))));
  app.post('/config/finding/step', ...h('triage', withFinding((req, x) => W.markStep(req, subject(x.f.id), x.plan))));
  app.post('/config/finding/feedback', ...h('triage', withFinding((req, x) => W.feedback(req, subject(x.f.id)))));
  app.post('/config/finding/ai', ...h('ai', withFinding(async (req, x) => {
    const hosts = (await ch.query('SELECT anyLast(hostname) AS hostname FROM siem.assets GROUP BY asset_id LIMIT 5000').catch(() => [])).map((r) => r.hostname).filter(Boolean);
    return G.start(req, subject(x.f.id), 'configuration', x.evidence, hosts);
  })));
  app.post('/config/finding/ai-cancel', ...h('ai', async (req) => { const id = String((req.body || {}).id || ''); return ID.test(id) ? G.cancel(req, subject(id)) : notFound; }));
  app.get('/config/finding/ai-job', ...h('read', async (req) => { const id = String(req.query.id || ''); return ID.test(id) ? G.job(subject(id), req) : notFound; }));
};
module.exports.one = one;
