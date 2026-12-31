'use strict';
// Server Configuration Risk: the evidence an AI suggestion is grounded in, shared by the finding page and the Slack alert so both see exactly the same lines (and the same evidence version).
const G = require('../guidance');
const P = require('../configcheck/playbooks');
const R = require('../configcheck/retrieve');
const W = require('../configcheck/workflow');
const V = require('../verify/docverify');
const model = require('./model');
const M = require('../recommend/model');

/** -> { f, host, fam, docs, facts, unknown, evidence } for one finding id of a computed assessment, or null. `described` (cached official pages, optional) adds quoted passages to the evidence the model sees. */
function findingFull(a, id, described = null) {
  const f = a.findings.find((x) => x.id === id) || a.not_run.find((x) => x.id === id); if (!f) return null;
  const host = a.hosts.find((h) => h.asset_id === f.asset_id) || {}; const fam = host.os_family || 'unknown';
  const docs = model.docsFor(f, fam); const base = model.factsOf(f, host.os, docs); const unknown = model.unknownOf(f, docs);
  // quoted passages are shown to the model but are not part of the evidence VERSION: retrieving a page must not make every saved suggestion "out of date"
  const quotes = described ? W.excerptFacts(described).map((x, i) => ({ ...x, ref: `E${base.length + i + 1}`, volatile: true })) : [];
  const facts = [...base, ...quotes];
  return { f, host, fam, docs, facts, unknown, evidence: G.evidenceOf(`Configuration risk finding ${f.check_id} on ${f.host}`, facts, unknown) };
}
const subjectOf = (id) => 'cfgrisk:' + id;

/** the playbook and the described official pages of a finding (what is stored: no network). Only server checks have a playbook. */
async function sourcesOf(x, now = Date.now(), cache = null) {
  const platform = x.fam === 'windows' ? 'windows' : x.fam === 'linux' ? 'linux' : '';
  const pb = platform && /^(LNX|WIN)-/.test(x.f.check_id || '') ? P.playbook(platform, x.f.check_id) : null;
  const wanted = P.wantedSources(pb);
  const probe = [V.hostProduct(x.host.os_obj || { name: x.host.os })].filter(Boolean);
  const stored = cache || (wanted.length ? await R.cached(wanted.map((w) => w.url)) : { records: new Map(), storage: 'database' });
  const described = R.describe(wanted, stored, now, probe);
  return { pb, wanted, described, finding: { check_id: x.f.check_id, platform, os_family: x.fam, os: { name: x.host.os || '', verified: !!(x.f.os && x.f.os.verified) } } };
}
/** findingFull with the stored official passages added -> { ...x, src } */
async function loadFinding(a, id, now = Date.now(), cache = null) {
  const first = findingFull(a, id); if (!first) return null;
  const src = await sourcesOf(first, now, cache);
  const x = findingFull(a, id, src.described); return { ...x, src };
}

/** the record the Slack sender decides on and renders. Only verified product data, the saved suggestion, and documentation the product registered. No secret: facts are masked when built. */
function slackRecord(x, saved) {
  const { f, host, docs } = x; const r = saved.result;
  const v = V.verify({ steps: r.steps, evidenceLines: saved.evidence_lines || x.evidence.lines, finding: x.src.finding, pb: x.src.pb, described: x.src.described, now: Date.now(), reviewedIds: require('../verify/attach').reviewed() });
  const cited = new Map(); for (const st of v.steps) if (st.status === 'supported') for (const c of st.citations) cited.set(c.url, { publisher: c.publisher, title: c.title, url: c.url, retrieved_ts: c.retrieved_ts });
  return { id: f.id, evidence_hash: x.evidence.hash, severity: f.severity, title: M.clip(f.title, 180), host: M.clip(f.host, 160), os: M.clip(host.os || '', 80), category_label: model.CATEGORIES[f.category].label, kind_label: model.KINDS[f.kind],
    observed: M.clip(f.observed, 260), expected: M.clip(f.expected, 260), evidence_source: M.clip(f.evidence_source, 160), last_checked: f.last_checked || '', host_score: f.host_score === undefined ? null : f.host_score,
    model: saved.model || '', path: `#/config-risk?finding=${f.id}`, docs: docs.map((d) => ({ publisher: d.publisher, title: d.title, url: d.url })),
    verification: { state: v.summary.state, actionable: v.summary.actionable, supported: v.summary.supported, unverified: v.summary.unverified, conflict: v.summary.conflict, checked_at: v.summary.checked_at, steps: v.steps.map((st) => ({ status: st.status, reasons: st.reasons.slice(0, 2) })), sources: [...cited.values()].slice(0, 4) },
    suggestion: { explanation: r.explanation, steps: r.steps.map((s) => ({ text: s.text, refs: s.refs })), uncertainty: r.uncertainty, missing_context: r.missing_context } };
}
module.exports = { findingFull, loadFinding, sourcesOf, subjectOf, slackRecord };
