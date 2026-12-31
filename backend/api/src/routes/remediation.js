'use strict';
// Guided vulnerability remediation (docs/guided-remediation.md). Reading only, apart from an optional AI explanation that changes nothing. Statuses are changed by the existing
// POST /vuln/findings/:id/status (confirmed and audited). Nothing here patches, configures or runs anything.
//   GET  /remediation/:id         verified facts, ordered steps, alternatives, citations, blast radius, saved AI guidance
//   POST /remediation/:id/ai      (permission `ai`) start the optional AI explanation          GET /remediation/:id/ai-job   whether it has finished
//   GET  /ai/model-check          is the configured model server reachable and the model installed?
const ch = require('../ch');
const auth = require('../auth');
const C = require('../remediation/collect');
const G = require('../guidance');
const W = require('../configcheck/workflow');

const ID = /^[A-Za-z0-9._:-]{4,120}$/;
const notFound = { __status: 404, error: 'this vulnerability finding does not exist (it may have aged out of retention)' };
const subject = (id) => 'vuln:' + id;

module.exports = (app, h) => {
  async function load(req) {
    const id = String(req.params.id || ''); if (!ID.test(id)) return null;
    const d = await C.read(id); if (!d) return null;
    return { id, d, evidence: G.evidenceOf(`Vulnerability ${d.finding.cve_id} in ${d.finding.package}`, [...d.plan.facts, ...W.excerptFacts(d.sources)], d.plan.unknown) };
  }
  app.get('/remediation/:id', ...h('read', async (req) => {
    const x = await load(req); if (!x) return notFound;
    const { source_urls, ...data } = x.d;
    return { ...data, progress: await W.progress(subject(x.id)), ...(await G.view(subject(x.id), x.evidence, req)), can: { ai: auth.can(req.user.role, 'ai'), status: auth.can(req.user.role, 'finding_status'), triage: auth.can(req.user.role, 'triage') }, generated: new Date().toISOString() };
  }));
  app.post('/remediation/:id/ai', ...h('ai', async (req) => {
    const x = await load(req); if (!x) return notFound;
    const hosts = (await ch.query('SELECT anyLast(hostname) AS hostname FROM siem.assets GROUP BY asset_id LIMIT 5000').catch(() => [])).map((r) => r.hostname).filter(Boolean);
    return G.start(req, subject(x.id), 'remediation', x.evidence, hosts);
  }));
  const withFinding = (fn) => async (req) => { const x = await load(req); return x ? fn(req, x) : notFound; };
  app.post('/remediation/:id/sources', ...h('triage', withFinding((req, x) => W.retrieve(req, subject(x.id), x.d.source_urls))));
  app.post('/remediation/:id/step', ...h('triage', withFinding((req, x) => W.markStep(req, subject(x.id), x.d.plan.steps))));
  app.post('/remediation/:id/feedback', ...h('triage', withFinding((req, x) => W.feedback(req, subject(x.id)))));
  app.post('/remediation/:id/ai-cancel', ...h('ai', async (req) => { const id = String(req.params.id || ''); return ID.test(id) ? G.cancel(req, subject(id)) : notFound; }));
  app.get('/remediation/:id/ai-job', ...h('read', async (req) => { const id = String(req.params.id || ''); return ID.test(id) ? G.job(subject(id), req) : notFound; }));
  app.get('/ai/model-check', ...h('read', async (req) => G.modelStatus(req)));
};
