'use strict';
// Identifiers of a vulnerability record (docs/vulnerability-feed.md). A package advisory id is whatever the feed calls it: a canonical CVE id (CVE-2026-1234), a distribution advisory
// (UBUNTU-CVE-2026-1234, DEBIAN-CVE-…, RHSA-2024:1234), a GitHub or language advisory (GHSA-…, PYSEC-…, GO-…). They are DIFFERENT identifiers: the data model has no alias table, so an advisory
// id is never treated as the canonical CVE it mentions. This module only validates an id and explains an empty result; it never maps one id to another.
const ID_RX = /^[A-Za-z0-9][A-Za-z0-9._:+-]{2,127}$/;
const CANON_RX = /^CVE-\d{4}-\d{4,}$/i;
const MAX_LEN = 128;

// {ok, id, kind: 'cve'|'advisory'} or {ok:false, code, error}. The id is trimmed and otherwise left exactly as given: nothing is upper-cased, cut or rewritten.
function parse(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return { ok: false, code: 'empty', error: 'No CVE or advisory identifier was given.' };
  const s = String(raw).trim();
  if (s.length > MAX_LEN) return { ok: false, code: 'too_long', error: `An identifier is at most ${MAX_LEN} characters; this one has ${s.length}.` };
  if (!ID_RX.test(s)) return { ok: false, code: 'invalid_characters', error: 'A CVE or advisory identifier contains only letters, digits and . _ : + - (for example CVE-2026-1234 or UBUNTU-CVE-2026-1234).' };
  return { ok: true, id: s, kind: CANON_RX.test(s) ? 'cve' : 'advisory' };
}
// The canonical CVE an advisory id ENDS with, e.g. UBUNTU-CVE-2026-113425 -> CVE-2026-113425. It is only a suggestion for a related search: the two ids are not the same record.
function mentionedCve(id) {
  const m = /(?:^|[-_:])(CVE-\d{4}-\d{4,})$/i.exec(String(id || ''));
  return m && m[1].toUpperCase() !== String(id).toUpperCase() ? m[1].toUpperCase() : null;
}

const FILTER_LABEL = { status: 'status', asset: 'host', severity: 'severity', scope: 'scope', exploited: 'known-exploited', image: 'image', q: 'search text' };
// Why is the list empty? Built only from what the system measured: findings with this id (ignoring filters, then ignoring each filter in turn), the feed, and the installed inventory.
// in: { id, kind, counts: {any, matching, byStatus, hiddenBy:{filter: n}}, active: {filter: value}, feed: {state, advisories:[{package, source, updated}], error?}, installed: {hosts_with_package, affected, latest_scan, examples[]}, related: [{id, where}] }
function explain(x) {
  const c = x.counts || {}; const kindWord = x.kind === 'cve' ? 'CVE' : 'advisory';
  const act = Object.keys(x.active || {}).filter((k) => FILTER_LABEL[k]);
  if (c.matching > 0) return { code: 'matching', title: `${c.matching} finding${c.matching === 1 ? '' : 's'} match ${x.id}.`, text: '', actions: [] };
  if (c.any > 0) {
    const hiders = act.filter((k) => (c.hiddenBy || {})[k] > 0);
    const st = Object.entries(c.byStatus || {}).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k.replace(/_/g, ' ')}`).join(', ');
    return { code: 'hidden_by_filters', title: `${c.any} finding${c.any === 1 ? ' exists' : 's exist'} for ${x.id}, but the current filters hide ${c.any === 1 ? 'it' : 'them'}.`,
      text: `Recorded findings for this ${kindWord} id by status: ${st || 'none'}. ${hiders.length ? 'Hidden by: ' + hiders.map((k) => `${FILTER_LABEL[k]} (${x.active[k]})`).join(', ') + '.' : 'Several filters combined hide them.'}`,
      actions: [...hiders.map((k) => ({ label: `Remove the ${FILTER_LABEL[k]} filter`, set: { [k]: k === 'status' ? 'all' : '' } })), { label: 'Show all statuses and remove other filters', set: { status: 'all', asset: '', severity: '', scope: '', exploited: '', image: '', q: '' } }] };
  }
  // no stored finding for this id at all
  const f = x.feed || {}; const adv = f.advisories || []; const inst = x.installed || {};
  const related = (x.related || []).slice(0, 5);
  if (f.state === 'unavailable') return { code: 'feed_unavailable', title: `No finding is recorded for ${x.id}, and the CVE feed could not be read.`, text: `${f.error || 'The feed is empty or unreadable'}, so it is not known whether this ${kindWord} id is in the data at all. This is not a finding of "no vulnerability".`, actions: [], related };
  if (!adv.length) return { code: 'not_in_data', title: `${x.id} is not in the loaded vulnerability data.`, text: `No finding is recorded for it and the loaded CVE feed has no advisory with exactly this id. ${related.length ? 'Similar identifiers are listed below. They are different records and are not treated as the same.' : 'It may be spelled differently in the feed, belong to a source that has not been imported, or not exist.'}`, actions: [], related };
  const pk = [...new Set(adv.map((a) => a.package))].slice(0, 5).join(', ');
  const feedAt = adv.map((a) => String(a.updated || '')).sort().pop();
  const base = { related, advisory: { packages: pk, sources: [...new Set(adv.map((a) => a.source).filter(Boolean))], updated: feedAt } };
  if (!inst.hosts_with_package) return { code: 'package_not_installed', title: `The advisory for ${x.id} is in the feed, but no host in the latest inventory has the package.`, text: `The advisory is for ${pk}. No finding is recorded because nothing installed is affected as far as the latest inventory shows.`, actions: [], ...base };
  if (!inst.affected) return { code: 'not_affected_by_rules', title: `The advisory for ${x.id} is in the feed, but no installed version falls in its affected range.`, text: `${inst.hosts_with_package} host${inst.hosts_with_package === 1 ? ' has' : 's have'} ${pk} installed. Their versions, distribution or package type do not match the advisory's rules (the same rules the package view and the processor use), so no finding is recorded.`, actions: [], ...base };
  const later = feedAt && inst.latest_scan && feedAt > String(inst.latest_scan);
  return { code: later ? 'feed_newer_than_scan' : 'no_finding_recorded', title: `${inst.affected} host${inst.affected === 1 ? ' is' : 's are'} affected by ${x.id} according to the live assessment, but no finding is recorded yet.`,
    text: later ? `The advisory was added to the feed (${feedAt}) after the newest inventory scan of the affected hosts (${inst.latest_scan}). Findings are recorded when a software inventory snapshot is processed, so they appear after the next scan and once the processor has reloaded the feed.`
      : `The advisory predates the newest inventory scan (${inst.latest_scan}), yet no finding is stored. Findings are recorded by the processor when it handles an inventory snapshot; check that the processor is running and has loaded the CVE feed (it reloads periodically). Nothing has been invented: this page shows only recorded findings.`, actions: [], ...base };
}
module.exports = { parse, mentionedCve, explain, ID_RX, CANON_RX, MAX_LEN, FILTER_LABEL };
