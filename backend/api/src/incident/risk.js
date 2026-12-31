'use strict';
// Incident investigation: how the severity, risk score and confidence were calculated, component by component, and what missing data does and does not change. Pure.
//
// The numbers are computed by the correlation engine (backend/services/ai/incidents.py) and stored on the incident. This module RECOMPUTES them from the stored members with the same
// formula and checks the sum against the stored value: if it matches, the components shown ARE the calculation; if it does not (a sampled incident, or an engine of another version),
// the page says it could not reproduce the stored value and shows the stored value unchanged. A risk score is a prioritisation aid, never a probability, and is not an outcome.
const SEV = ['low', 'medium', 'high', 'critical'];
const clamp = (x, lo, hi) => Math.max(lo, Math.min(hi, x));
const sevIndex = (s) => Math.max(0, SEV.indexOf(s));

/** inc: stored incident row; detail: parsed detail JSON; members: stored member rows */
function riskBreakdown(inc, detail, members) {
  const maxLevel = members.reduce((m, a) => Math.max(m, Number(a.level) || 0), 0); const nRules = (detail.rules || []).length || new Set(members.map((a) => a.rule_id)).size;
  const cats = (detail.categories || []).length;
  const reasons = detail.severity_reasons || []; const base = detail.base_severity || '';
  const bump = sevIndex(inc.severity) > sevIndex(base) || reasons.some((r) => /progression|threat-intel indicator match is corroborated|possible spread/.test(r));
  const parts = [
    { key: 'highest_level', label: 'Highest alert level', formula: `${maxLevel} × 5`, points: maxLevel * 5, why: `The most severe alert in the incident has level ${maxLevel}.` },
    { key: 'rule_diversity', label: 'Different rules that fired', formula: `6 × min(4, ${Math.max(0, nRules - 1)})`, points: 6 * Math.min(4, Math.max(0, nRules - 1)), why: `${nRules} distinct rule${nRules === 1 ? '' : 's'}; each beyond the first adds 6, up to 4 extra.` },
    { key: 'telemetry_areas', label: 'Telemetry areas involved', formula: `5 × min(3, ${Math.max(0, cats - 1)})`, points: 5 * Math.min(3, Math.max(0, cats - 1)), why: `${cats} area${cats === 1 ? '' : 's'} (${(detail.categories || []).join(', ') || 'none recorded'}); each beyond the first adds 5, up to 3 extra.` },
    { key: 'progression', label: 'Progression or spread bonus', formula: bump ? '+10' : '0', points: bump ? 10 : 0, why: bump ? 'The severity was raised one band for progression across ATT&CK tactics, a corroborated threat-intel match, or activity on several hosts.' : 'No progression, corroborated threat-intel match or multi-host spread.' }];
  const sum = parts.reduce((a, p) => a + p.points, 0); const calculated = clamp(Math.trunc(sum), 1, 100);
  const sampled = Number(inc.alert_count) > members.length; const verified = calculated === Number(inc.risk_score) && !sampled;
  return { score: Number(inc.risk_score), calculated, parts, sum, verified,
    note: verified ? 'Recomputed from the stored alerts with the engine\'s formula; the components add up to the stored score.' : sampled ? `Only ${members.length} of ${inc.alert_count} alerts are stored with this incident, so the score cannot be recomputed exactly. The stored value is shown unchanged.` : `The components add up to ${calculated}, but the stored score is ${inc.risk_score} (the engine version may differ). The stored value is shown unchanged.`,
    meaning: 'Risk is a number from 1 to 100 that orders incidents for review. It is a prioritisation aid, not a probability that an attack is happening or has succeeded, and it is not the severity of any single detection.' };
}

/** confidence = how well independent evidence supports "something real happened here". Not a probability, and not the outcome. */
function confidenceBreakdown(inc, detail, members) {
  const nRules = (detail.rules || []).length || new Set(members.map((a) => a.rule_id)).size; const cats = (detail.categories || []).length; const tactics = (detail.tactics || []).length;
  const sources = new Set(members.map((a) => a.source)); const n = Number(inc.alert_count) || members.length;
  const parts = [{ key: 'base', label: 'Starting value', points: 20, why: 'Every incident starts at 20.' }];
  if (nRules > 1) parts.push({ key: 'rules', label: 'Several different rules fired', points: 15 * Math.min(2, nRules - 1), why: `${nRules} distinct rules corroborate each other (+15 each beyond the first, up to 2).` });
  if (cats > 1) parts.push({ key: 'areas', label: 'Several telemetry areas', points: 10 * Math.min(2, cats - 1), why: `Evidence from ${cats} areas (+10 each beyond the first, up to 2).` });
  if (sources.has('ioc')) parts.push({ key: 'ioc', label: 'Threat-intel indicator match', points: 20, why: 'An indicator from a loaded feed matches. A feed match is context, not proof.' });
  if (tactics >= 3) parts.push({ key: 'tactics', label: 'Several ATT&CK tactics', points: 10, why: `${tactics} tactics mapped by rules (rule mapping, not confirmed activity).` });
  if (n >= 5) parts.push({ key: 'persistence', label: 'Persistent: five or more alerts', points: 5, why: `${n} alerts rather than a one-off.` });
  if (sources.size && [...sources].every((s) => s === 'ai-detector' || s === 'ueba')) parts.push({ key: 'unconfirmed_only', label: 'Only AI-detector or UEBA findings', points: -15, why: 'These are statistical judgements about unusual behaviour and are unconfirmed (reduces confidence).' });
  if (n === 1) parts.push({ key: 'single', label: 'A single alert', points: -10, why: 'Nothing corroborates it (reduces confidence).' });
  const sum = parts.reduce((a, p) => a + p.points, 0); const calc = clamp(sum, 5, 95); const band = calc >= 70 ? 'high' : calc >= 40 ? 'medium' : 'low';
  const verified = calc === Number(inc.confidence_score) && band === inc.confidence && Number(inc.alert_count) <= members.length;
  return { score: Number(inc.confidence_score), band: inc.confidence, calculated: calc, parts, verified,
    note: verified ? 'Recomputed from the stored alerts; the components add up to the stored confidence.' : 'Could not be reproduced exactly from the stored alerts (sampled or another engine version). The stored value is shown unchanged.',
    meaning: 'Detection confidence says how well independent evidence supports that something real was detected. It is not a probability and says nothing about whether an attack succeeded.' };
}

/** why the severity is what it is (the engine's own reasons): separate from risk and from confidence */
const severityView = (inc, detail) => ({ value: inc.severity, base: detail.base_severity || inc.severity, reasons: detail.severity_reasons || [], meaning: 'Severity starts at the highest alert\'s band and moves up at most one band. It describes the detections, not the outcome.' });

/** the queue priority (risk x analyst feedback x host criticality): ordering only */
const priorityView = (detail) => ({ value: Number(detail.priority) || null, notes: detail.priority_notes || [], meaning: 'Priority orders the incident queue: risk, adjusted by analysts\' past decisions on the same rules and by host criticality an administrator set. It changes no severity, risk or confidence.' });

/** what is missing or unmapped, and what that does to the numbers: never silently */
function gapsOf(inp) {
  const out = []; const { members, events, eventIdsWanted, assets, network, detail, ipOwner } = inp;
  const noAsset = members.filter((m) => !m.asset_id).length;
  if (noAsset) out.push({ key: 'unmapped_alerts', text: `${noAsset} alert${noAsset === 1 ? '' : 's'} carry no asset id, so the affected host is unknown for them.`, effect: 'No effect on severity, risk or confidence. The host list and asset context are incomplete.' });
  const ips = [...new Set([...(network.sources || []), ...(network.destinations || [])].map((x) => x.value))]; const unmappedIps = ips.filter((ip) => !ipOwner.has(ip) && !/^(0\.0\.0\.0|127\.)/.test(ip));
  if (unmappedIps.length) out.push({ key: 'unmapped_ips', text: `${unmappedIps.length} address${unmappedIps.length === 1 ? '' : 'es'} in the evidence map to no inventoried host (${unmappedIps.slice(0, 4).join(', ')}${unmappedIps.length > 4 ? ', …' : ''}).`, effect: 'No effect on severity, risk or confidence. It is not known whether they are inside or outside your estate.' });
  const missing = eventIdsWanted.length - events.length; if (missing > 0) out.push({ key: 'events_missing', text: `${missing} of ${eventIdsWanted.length} linked event id${eventIdsWanted.length === 1 ? '' : 's'} could not be found (retention, or the event was never stored).`, effect: 'No effect on severity, risk or confidence (they use alerts, not events). The raw evidence behind those alerts is gone or not stored.' });
  if (!eventIdsWanted.length) out.push({ key: 'no_events', text: 'No alert links an event id, so no raw event can be shown.', effect: 'No effect on the scores.' });
  if (network.firewall.state === 'unknown') out.push({ key: 'no_firewall_action', text: 'No linked record states a firewall action.', effect: 'No effect on the scores. The outcome of the traffic is unknown.' });
  const noCrit = assets.filter((a) => !a.criticality); if (assets.length && noCrit.length) out.push({ key: 'no_criticality', text: `${noCrit.length} of ${assets.length} affected host${assets.length === 1 ? '' : 's'} ha${noCrit.length === 1 ? 's' : 've'} no criticality set (${noCrit.slice(0, 3).map((a) => a.hostname).join(', ')}).`, effect: 'Queue priority only: a host nobody classified has no effect on priority (unknown is not treated as normal or as important). Severity, risk and confidence never use it.' });
  const stale = assets.filter((a) => a.last_seen && Date.now() - Date.parse(a.last_seen) > 48 * 3600000); if (stale.length) out.push({ key: 'stale_asset', text: `${stale.length} affected host${stale.length === 1 ? '' : 's'} ha${stale.length === 1 ? 's' : 've'} not reported for more than 48 hours (${stale.slice(0, 3).map((a) => a.hostname).join(', ')}).`, effect: 'No effect on the scores. Its current state is not known.' });
  if (detail && detail.timeline_truncated) out.push({ key: 'timeline_truncated', text: 'The incident has more detection groups than the stored timeline holds.', effect: 'The scores use every alert; the timeline lists the most important groups.' });
  return out;
}

module.exports = { riskBreakdown, confidenceBreakdown, severityView, priorityView, gapsOf, SEV };
