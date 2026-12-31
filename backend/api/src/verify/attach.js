'use strict';
// Adds the documentation check to what a finding page returns about its AI suggestion. Computed at VIEW time from the saved suggestion and the pages retrieved so far, so the source-check time
// shown is the real one and a page that changed after generation changes the verdict. Nothing is stored and nothing here changes a finding.
const V = require('./docverify');
const REG = require('../configcheck/sources.json');
const reviewed = () => (Array.isArray(REG.reviewed_version_independent) ? REG.reviewed_version_independent.filter((x) => x && typeof x.check_id === 'string' && x.reviewed_by && x.reviewed_on).map((x) => x.check_id) : []);
const NOT_AVAILABLE = { available: false, reason: 'No documentation check exists for this kind of finding, so every suggestion here is unverified.', steps: [], summary: null };

/** view: what guidance.view returned. ctx: { finding: {check_id, platform, os_family, os}, pb, described } or null -> view + ai_verification */
function attach(view, ctx, now = Date.now()) {
  if (!view || !view.ai || !view.ai.result || !Array.isArray(view.ai.result.steps)) return { ...view, ai_verification: ctx ? { available: true, steps: [], summary: null } : NOT_AVAILABLE };
  if (!ctx) return { ...view, ai_verification: NOT_AVAILABLE };
  const out = V.verify({ steps: view.ai.result.steps, evidenceLines: view.ai.evidence_lines || [], finding: ctx.finding, pb: ctx.pb, described: ctx.described, now, reviewedIds: reviewed() });
  return { ...view, ai_verification: { available: true, ...out, status_text: Object.fromEntries(Object.entries(V.STATUS).map(([k, v]) => [k, { label: v[0], help: v[1] }])), reason_text: V.REASON } };
}
module.exports = { attach, reviewed, NOT_AVAILABLE };
