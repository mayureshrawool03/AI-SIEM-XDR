'use strict';
// Recommendations (README "Recommendations"): the shape of one recommendation and the wording that every category shares. Pure: no database, no network.
// Honesty rules that everything here follows:
//  * "confirmed" holds only statements that restate stored records. "notConfirmed" says what those records do NOT show. Nothing says an attack succeeded or failed.
//  * Entities come only from query rows. KNOWN = named in the evidence. POTENTIAL = connected to a known entity by a relationship seen in stored data, with the reason. Nothing else.
//  * Likely impact is a fixed, conditional sentence per category, always labelled as an estimate with what it is based on.
const crypto = require('crypto');
const { mask } = require('../eventfmt');

const SEVERITIES = ['critical', 'high', 'medium', 'low'];
const STATUSES = ['new', 'in_progress', 'resolved', 'dismissed'];
const CATEGORIES = {
  incident: 'Open incident', authentication: 'Credential access', detection: 'Repeated detection', threat_intel: 'Threat intelligence match', vulnerability: 'Vulnerability',
  exposure: 'Network exposure', configuration: 'Configuration', integrity: 'File integrity', agent_health: 'Agent health', response: 'Pending response', behavior: 'Unusual behaviour (unconfirmed)',
};
const rankSev = (s) => { const i = SEVERITIES.indexOf(s); return i < 0 ? 4 : i; };
const worst = (list, floor = 'low') => list.reduce((a, s) => (rankSev(s) < rankSev(a) ? s : a), floor);
const bandOf = (level) => (level >= 13 ? 'critical' : level >= 10 ? 'high' : level >= 7 ? 'medium' : 'low');

const clip = (v, n = 200) => { const s = mask(String(v === null || v === undefined ? '' : v).replace(/[\u0000-\u001f\u007f]+/g, ' ').trim()); return s.length > n ? s.slice(0, n - 1).trimEnd() + '…' : s; };
const recId = (category, key) => 'REC-' + crypto.createHash('sha1').update(category + '|' + key).digest('hex').slice(0, 14);
const plural = (n, one, many) => `${Number(n).toLocaleString('en-GB')} ${Number(n) === 1 ? one : many || one + 's'}`;
// a stored 'YYYY-MM-DD HH:MM:SS[.fff]' (UTC), or an ISO string that already carries its zone (it used to be read as invalid, which emptied the last-seen time of agent-health alerts)
const dbMs = (s) => { const t = String(s || '').replace(' ', 'T'); const ms = Date.parse(/(Z|[+-]\d\d:?\d\d)$/i.test(t) ? t : t + 'Z'); return Number.isFinite(ms) && ms > 86400000 * 400 ? ms : null; };
const iso = (s) => { const ms = dbMs(s); return ms === null ? '' : new Date(ms).toISOString(); };
/** a stored or ISO time inside a sentence: "2026-11-25 10:00 UTC" */
const utcText = (s) => { const t = String(s || ''); const ms = Date.parse(t.includes('T') ? t : t.replace(' ', 'T') + 'Z'); return Number.isFinite(ms) && ms > 86400000 * 400 ? new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : 'not recorded'; };

// shared or built-in account names: the same name on two hosts says nothing about the same person or credential, so they never link hosts
const GENERIC_USER = /^(root|system|local ?service|network ?service|administrator|admin|nobody|daemon|www-data|guest|anonymous|unknown|n\/a|-|_.*|.*\$|nt authority\\.*)$/i;
const isGenericUser = (u) => !u || GENERIC_USER.test(String(u).replace(/\(uid=\d+\)$/, '').trim());
const baseUser = (u) => String(u || '').replace(/\(uid=\d+\)$/, '').trim();

const enc = encodeURIComponent;
// links into the existing pages of the console
const LINK = {
  alert: (id) => `#/event?index=alerts&id=${enc(id)}`, event: (id) => `#/event?index=events&id=${enc(id)}`, incident: (id) => `#/incidents?status=all&range=90d&open=${enc(id)}`,
  host: (id) => `#/assets?asset=${enc(id)}`, hostTab: (id, tab) => `#/assets?asset=${enc(id)}&tab=${tab}`, user: (u, range) => `#/security-events?user=${enc(u)}&range=${range}`,
  source: (ip, range) => `#/security-events?src=${enc(ip)}&range=${range}`, rule: (r, range) => `#/security-events?rule=${enc(r)}&range=${range}`,
  package: (p) => `#/vulnerabilities?q=${enc(p)}`, port: (p) => `#/ports?port=${enc(p)}`, check: () => '#/sca', response: () => '#/response', ioc: (v) => `#/threat-intel?q=${enc(v)}&range=30d`,
  ueba: () => '#/ueba',
};

/** an ordered set of entities: adding one that is already there adds up its count and keeps every reason once */
function bag() {
  const m = new Map();
  return {
    add(id, name, why, count = 0, extra = {}) {
      if (id === undefined || id === null || id === '') return;
      const x = m.get(id) || { id: String(id), name: clip(name || id, 120), why: [], count: 0, ...extra };
      if (why && !x.why.includes(why) && x.why.length < 4) x.why.push(clip(why, 220));
      x.count += Number(count) || 0; m.set(id, x);
    },
    has: (id) => m.has(id), get size() { return m.size; }, list: () => [...m.values()],
  };
}

function newRec(category, key, fields) {
  return {
    id: recId(category, key), key: String(key), category, category_label: CATEGORIES[category], kind: category === 'behavior' ? 'unconfirmed' : 'confirmed',
    title: '', issue: '', why: '', severity: 'low', severity_basis: '', confidence: 'medium', confidence_basis: '', time_basis: 'range', first_ts: '', last_ts: '',
    confirmed: [], notConfirmed: [], evidence: [], evidence_total: 0, known: { hosts: bag(), users: bag(), sources: bag(), services: bag(), assets: bag() },
    unknown: [], impact: { potential: [] }, remediation: [], actions: [], links: {}, ...fields,
  };
}
const evidence = (rec, type, label, href, ts = '', detail = '') => { if (rec.evidence.length < 25) rec.evidence.push({ type, label: clip(label, 180), href, ts, detail: clip(detail, 180) }); };
const step = (rec, text, detail = '') => rec.remediation.push({ text: clip(text, 400), detail: clip(detail, 300) });
const estimate = (rec, text, basis) => rec.impact.potential.push({ text, basis });
/** an action the person may request through the existing response workflow. Only targets taken from the evidence are ever offered */
const offer = (rec, action, target, extra = {}) => { if (target && rec.actions.length < 8 && !rec.actions.some((a) => a.action === action && a.target === target)) rec.actions.push({ action, target: String(target), ...extra }); };

module.exports = { utcText, SEVERITIES, STATUSES, CATEGORIES, rankSev, worst, bandOf, clip, recId, plural, dbMs, iso, isGenericUser, baseUser, LINK, bag, newRec, evidence, step, estimate, offer };
