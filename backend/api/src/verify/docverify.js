'use strict';
// Source-grounded verification of AI-suggested actions (docs/ai-guidance.md, "Documentation check"). PURE: no network, no database, no model. Nothing here is decided by an AI.
//
// What "documentation-supported" means, and all it means: a suggested ACTION was matched, by fixed rules, to a passage of an OFFICIAL page that was retrieved by this product, and that page applies to the
// host's platform and version. It is NOT evidence that the host has the configuration, and NOT a statement that applying the action is safe in this environment: those need the host evidence and a
// human decision, and the result says so. A suggestion is "Unverified" (never silently verified) when:
//   no official source is registered | the page was not retrieved or could not be reached | the retrieved page no longer contains the wording | no registered passage states the recommended action |
//   the step is not the action the documentation describes (or contradicts it) | the documentation's version cannot be tied to the host | the page is older than the freshness limit |
//   the step cites evidence that does not exist or links to an address that is not one of the registered sources.
// "Conflict" is shown when sources disagree or a page has changed since an earlier retrieval.
const STATUS = {
  supported: ['Documentation-supported', 'The action matches a passage of an official page that applies to this host. It does not prove the host has this configuration or that the change is safe here.'],
  unverified: ['Unverified', 'No applicable official passage supports this action (see the reasons). Treat it as an AI suggestion only.'],
  conflict: ['Sources conflict or changed', 'Sources disagree, or an official page changed after it was last relied on. Read the current page before acting.'],
  procedural: ['Procedural step', 'Not a configuration change, so there is no documentation passage to check it against. It remains an AI suggestion.'],
};
const REASON = {
  no_playbook: 'No documented action is registered for this kind of finding, so there is nothing to check this step against.',
  no_source: 'No official source is registered for this finding.',
  fetch_off: 'Retrieving official pages is switched off on this server (GUIDANCE_SOURCE_FETCH), so no source could be checked.',
  not_retrieved: 'The official page has not been retrieved yet. Use "Check official sources".',
  unreachable: 'The official page could not be reached on the last attempt.',
  not_allowed: 'The registered address is not on the allowed list, so it was not retrieved.',
  wording_missing: 'The retrieved page no longer contains the wording the registry relies on, so it cannot support this step.',
  no_supporting_passage: 'Documentation is registered for this setting, but no registered passage states the recommended action or value.',
  no_match: 'The step is not the action the documentation passage describes (it does not name the setting and its target).',
  contradicts: 'The step states a value or action that differs from the documented one.',
  stale: 'The page was retrieved more than 30 days ago. Check it again.',
  changed: 'The page changed since an earlier retrieval.',
  version_unclear: 'The documentation cannot be tied to this host\'s version.',
  platform_mismatch: 'The documentation is for another platform than this host.',
  bad_citation: 'The step cites evidence that is not in the finding\'s evidence.',
  unregistered_url: 'The step contains an address that is not one of the registered official sources; it is not shown as a link.',
};
const ACTION_VERB = /\b(set|change|disable|enable|require|remove|restrict|install|update|upgrade|patch|turn (?:on|off)|close|block|apply|configure|restart|reload|chmod|add|drop|replace)\b/i;
const PROCEDURAL_PHASES = ['confirm', 'assess', 'prepare', 'verify'];
const URL_IN_TEXT = /https?:\/\/[^\s)>\]]+/gi;
const FRESH_MS = 30 * 86400000;

const lower = (s) => String(s === undefined || s === null ? '' : s).toLowerCase();
const re = (src) => new RegExp(src, 'i');

/** the host's product word(s) a page would have to mention to cover this host: "windows server 2022", "windows 11"... '' when not recorded */
function hostProduct(os) {
  const name = lower((os && os.name) || '');
  const m = /windows server (\d{4}(?: r2)?)/.exec(name) || /windows (10|11)\b/.exec(name);
  return m ? m[0] : '';
}

/** is the step the ACTION of the playbook's verify descriptor? -> { ok, reason } */
function matchAction(text, v) {
  const t = lower(text).replace(/\(e\d+(?:\s*,\s*e\d+)*\)/g, ' ');                       // citations like (E2) are not part of the claim
  if (!v) return { ok: false, reason: 'no_match' };
  const at = (v.terms || []).map((x) => re(x).exec(t)).filter(Boolean).sort((a, b) => a.index - b.index)[0];
  if (!at) return { ok: false, reason: 'no_match' };
  if (v.needs && !re('\\b' + v.needs + '\\b').test(t)) return { ok: false, reason: 'no_match' };
  const near = t.slice(Math.max(0, at.index - 20), at.index + at[0].length + 90);
  if (v.numeric) {
    const nums = (t.slice(at.index + at[0].length, at.index + at[0].length + 90).match(/(?<![a-z0-9.])\d+(?![a-z0-9.])/g) || []);
    if (nums.some((n) => v.numeric.includes(n))) return { ok: true };
    return { ok: false, reason: nums.length ? 'contradicts' : 'no_match' };
  }
  if (v.forbid && re(v.forbid).test(near)) return { ok: false, reason: 'contradicts' };
  if (v.expect && !re(v.expect).test(near)) return { ok: false, reason: 'no_match' };
  return { ok: true };
}

/** the sources the playbook relies on for the APPLY action, with the passages found (or not) on the retrieved page. A source that was never retrieved still counts as registered: that is "not checked", not "no passage". */
function applyEvidence(described, pb) {
  const out = [];
  for (const s of (described && described.sources) || []) {
    if (!((pb && pb.cites) || []).some((c) => c.source === s.id && c.step === 'apply')) continue;
    const wants = [...s.supports.filter((x) => x.step === 'apply').map((x) => ({ ...x, found: true })), ...s.missing.filter((x) => x.step === 'apply').map((x) => ({ ...x, found: false }))];
    out.push({ source: s, passages: wants });
  }
  return { entries: out, any_registered: out.length > 0 };
}

/** version and platform applicability of one retrieved source to this host -> { state: 'confirmed'|'unclear'|'mismatch', text } */
function applicability(source, finding, reviewedIds) {
  if (finding.platform && finding.os_family && finding.platform !== finding.os_family) return { state: 'mismatch', text: `The documentation is for ${finding.platform}; this host is ${finding.os_family}.` };
  if (reviewedIds && reviewedIds.includes(finding.check_id)) return { state: 'confirmed', text: 'A reviewed registry entry states that this setting is documented the same in every release this product supports (a reviewed statement, not read from the page).' };
  const product = hostProduct(finding.os);
  if (finding.platform === 'windows') {
    if (!product) return { state: 'unclear', text: 'The host\'s Windows version was not recorded, so the page cannot be tied to it.' };
    if ((source.mentions || []).includes(product)) return { state: 'confirmed', text: `The page itself names ${product}, this host's operating system.` };
    return { state: 'unclear', text: `The page does not name ${product}. Applicability to this version is not confirmed: ${source.applies}.` };
  }
  return { state: 'unclear', text: `${source.applies}. The page documents the latest upstream release; this host's kernel or package version is not collected, so the page cannot be tied to it.` };
}

const citationOf = (s, passage, app) => ({ source_id: s.id, ref: s.ref, publisher: s.publisher, title: s.title, url: s.url, applies: s.applies, retrieved_ts: s.retrieved_ts || '', page_updated: s.updated || '', page_updated_basis: s.updated_basis || '',
  anchor: passage.anchor, excerpt: passage.excerpt || '', applicability: app, stale: !!s.stale, changed: !!s.changed });

/** ctx: { steps: [{text, refs, phase}], evidenceLines: [{ref, text}], finding: { check_id, platform, os_family, os }, pb, described, now, reviewedIds }
 *  -> { steps: [verification per step, same order], summary, checked_at } */
function verify(ctx) {
  const now = ctx.now || Date.now(); const lines = new Map((ctx.evidenceLines || []).map((l) => [l.ref, l.text])); const pb = ctx.pb; const described = ctx.described || { sources: [] };
  const urls = new Set((described.sources || []).map((s) => s.url)); const ev = applyEvidence(described, pb);
  const out = (ctx.steps || []).map((step, index) => {
    const text = String(step.text || ''); const reasons = []; const host = []; const doc = [];
    for (const r of step.refs || []) {
      if (!lines.has(r)) { reasons.push('bad_citation'); continue; }
      if (lower(lines.get(r)).startsWith('official source')) continue;                // a line that only NAMES a source is neither host evidence nor a passage
      host.push({ ref: r, text: lines.get(r) });
    }
    const links = (text.match(URL_IN_TEXT) || []).filter((u) => !urls.has(u.replace(/[.,;]+$/, '')));
    if (links.length) reasons.push('unregistered_url');
    const actionable = step.phase === 'apply' || (!PROCEDURAL_PHASES.includes(step.phase) && ACTION_VERB.test(text));
    const base = { index, actionable, host_evidence: host, citations: [], reasons: [], checks_before: [], links_suppressed: links.length > 0 };
    if (!actionable) return { ...base, status: 'procedural', reasons };
    const fail = (rs, status = 'unverified') => ({ ...base, status, reasons: [...new Set([...reasons, ...rs])] });
    if (!pb) return fail(['no_playbook']);
    base.checks_before = [pb.impact ? `Service impact: ${pb.impact}` : '', pb.backup ? `Before changing: ${pb.backup}` : '', 'Confirm the current value on this host with the read-only command in the plan: documentation does not show what this host has.', 'Test on a similar non-production system and agree a maintenance window.'].filter(Boolean);
    if (!(described.sources || []).length) return fail(['no_source']);
    const m = matchAction(text, pb.verify);
    if (!m.ok) return fail([pb.verify ? m.reason : 'no_match']);
    if (!ev.any_registered) return fail(['no_supporting_passage']);
    const rs = []; let conflict = false; let supportedSomewhere = false; let appUnclear = false;
    for (const e of ev.entries) {
      const s = e.source;
      if (s.state === 'not_allowed') { rs.push('not_allowed'); continue; }
      if (s.state === 'not_retrieved') { rs.push(described.fetch_enabled === false ? 'fetch_off' : 'not_retrieved'); continue; }
      if (s.state === 'failed') { rs.push('unreachable'); continue; }
      const found = e.passages.filter((p) => p.found);
      if (!found.length) { rs.push('wording_missing'); conflict = conflict || !!s.retrieved_ts; continue; }
      const app = applicability(s, ctx.finding, ctx.reviewedIds);
      if (app.state === 'mismatch') { rs.push('platform_mismatch'); continue; }
      for (const p of found) doc.push(citationOf(s, p, app));
      if (s.changed) { rs.push('changed'); conflict = true; }
      if (s.stale || (s.retrieved_ts && now - Date.parse(s.retrieved_ts) > FRESH_MS)) rs.push('stale');
      if (app.state !== 'confirmed') { rs.push('version_unclear'); appUnclear = true; }
      supportedSomewhere = true;
    }
    base.citations = doc;
    const all = [...new Set([...reasons, ...rs])];
    if (conflict && supportedSomewhere) return { ...base, status: 'conflict', reasons: all };                         // one source supports, another disagrees or changed
    if (!supportedSomewhere) return { ...base, status: 'unverified', reasons: all.length ? all : ['no_supporting_passage'] };
    if (reasons.length || rs.includes('stale') || appUnclear) return { ...base, status: 'unverified', reasons: all };
    return { ...base, status: 'supported', reasons: all };
  });
  const checked = out.flatMap((s) => s.citations.map((c) => c.retrieved_ts)).filter(Boolean).sort().pop() || '';
  const count = (k) => out.filter((s) => s.status === k).length;
  const summary = { steps: out.length, actionable: out.filter((s) => s.actionable).length, supported: count('supported'), unverified: count('unverified'), conflict: count('conflict'), procedural: count('procedural'), checked_at: checked,
    state: !out.some((s) => s.actionable) ? 'no_actionable' : count('supported') === out.filter((s) => s.actionable).length ? 'all' : count('supported') || count('conflict') ? 'partial' : 'none',
    fetch_enabled: described.fetch_enabled !== false, conflicts: described.conflicts || [] };
  return { steps: out, summary };
}

/** one finding without suggestions: what documentation exists at all (used when no AI result is saved yet) */
const label = (status) => (STATUS[status] || STATUS.unverified)[0];
module.exports = { verify, matchAction, applicability, hostProduct, applyEvidence, STATUS, REASON, label, FRESH_MS };
