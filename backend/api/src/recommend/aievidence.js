'use strict';
// Recommendations: what the model is given, and the API's own last check on what comes back. Pure.
// The model gets only what the recommendation page itself shows, as numbered lines it must cite. Its answer is TEXT ABOUT THAT EVIDENCE: it is never added to the blast radius, never changes a
// severity or a status, and never offers an action. The AI gateway validates the reply (services/ai/recommend_llm.py); here, any sentence naming a real host of this platform that was
// not in the evidence is removed as well.
const crypto = require('crypto');
const M = require('./model');

const MAX_CHARS = 7000;

function buildEvidence(rec) {
  const lines = []; const add = (text) => { if (text && lines.length < 30) lines.push({ ref: 'E' + (lines.length + 1), text: M.clip(text, 220) }); };
  for (const f of rec.impact.confirmed) add('Recorded: ' + f);
  for (const e of rec.evidence.slice(0, 12)) add(`${e.type}: ${e.label}${e.detail ? ' (' + e.detail + ')' : ''}${e.ts ? ' at ' + e.ts : ''}`);
  for (const h of rec.blast.known.hosts.slice(0, 8)) add(`Known host ${h.name}: ${h.why.join('; ')}${h.criticality ? '; criticality ' + h.criticality : ''}`);
  for (const h of rec.blast.potential.hosts.slice(0, 6)) add(`Possibly connected host ${h.name}: ${h.why.join('; ')}`);
  const doc = {
    category: rec.category_label, title: M.clip(rec.title, 160), severity: rec.severity, severity_basis: M.clip(rec.severity_basis, 200), confidence: rec.confidence, time_range: rec.time_range, first_seen: rec.first_ts, last_seen: rec.last_ts, issue: M.clip(rec.issue, 400),
    entities: { known_hosts: rec.blast.known.hosts.slice(0, 15).map((h) => h.name), potential_hosts: rec.blast.potential.hosts.slice(0, 10).map((h) => h.name), users: rec.blast.known.users.slice(0, 10).map((u) => u.name), source_addresses: rec.blast.known.sources.slice(0, 10).map((s) => s.name), services: rec.blast.known.services.slice(0, 10).map((s) => s.name), other_assets: rec.blast.known.assets.slice(0, 10).map((s) => s.name) },
    not_established: rec.notConfirmed.slice(0, 4), unknown: rec.blast.unknown.slice(0, 6), evidence: lines,
  };
  let text = JSON.stringify(doc);
  while (text.length > MAX_CHARS && doc.evidence.length > 4) { doc.evidence.pop(); text = JSON.stringify(doc); }
  // many long names can still be too much, and the gateway refuses an oversized request: shorten the longest list until it fits, and tell the model that names were left out
  while (text.length > MAX_CHARS) {
    const list = [...Object.values(doc.entities), doc.unknown, doc.not_established, doc.evidence].filter((l) => l.length > 1).sort((a, b) => JSON.stringify(b).length - JSON.stringify(a).length)[0];
    if (!list) break;
    list.pop(); doc.shortened = 'Some names or lines were left out to fit. Do not treat these lists as complete.'; text = JSON.stringify(doc);
  }
  return { text, refs: doc.evidence.map((l) => l.ref), lines: doc.evidence, hash: crypto.createHash('sha256').update(text).digest('hex').slice(0, 16) };
}

const word = (s) => String(s).toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** removes every sentence of the model's answer that names a host of this platform that the evidence does not contain -> { value, dropped } */
function dropForeignHosts(value, hostNames, evidenceText) {
  const ev = evidenceText.toLowerCase(); const dropped = [];
  const foreign = [...new Set(hostNames)].filter((h) => h.length >= 3 && !ev.includes(h.toLowerCase())).map((h) => ({ h, re: new RegExp(`(^|[^a-z0-9_.-])${word(h)}($|[^a-z0-9_-])`, 'i') }));
  const bad = (t) => foreign.find((f) => f.re.test(String(t)));
  const keepText = (t, where) => { const f = bad(t); if (f) { dropped.push(`${where}: removed because it names a host that is not in the evidence (${f.h})`); return false; } return true; };
  const v = { ...value };
  for (const k of ['summary', 'uncertainty']) if (v[k] && !keepText(v[k], k)) v[k] = '';
  for (const k of ['hypotheses', 'potential_impact']) v[k] = (v[k] || []).filter((x) => keepText(x.text, k));
  v.checks = (v.checks || []).filter((x) => keepText(x, 'checks'));
  return { value: v, dropped };
}

module.exports = { buildEvidence, dropForeignHosts, MAX_CHARS };
