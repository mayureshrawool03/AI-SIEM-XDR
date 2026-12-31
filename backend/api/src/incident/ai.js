'use strict';
// Incident investigation: the AI assessment as it is SHOWN. Pure.
// The model's text is untrusted. The AI service validates it when it is written (services/ai/incident_llm.py); this module checks it AGAIN when it is read, against the incident's own
// records, and withholds what it cannot support, so the page never shows the model inventing an address, an asset, an event, an attack outcome or an ATT&CK stage.
//   * every citation (E1 ...) is resolved to the stored alerts behind it and their linked event ids and times; a claim that says it OBSERVED something but resolves to nothing is withheld
//   * text that says an attack happened, succeeded or failed, that a response was carried out, or that anything is safe is withheld (UNSAFE below, plus incident-specific claims)
//   * an address that is not in the incident's records, or a host of the inventory that is not part of the incident, is withheld
//   * an ATT&CK stage that no rule of the incident maps to is shown as an unverified suggestion, never as a mapping
// What is withheld is listed with the reason. Nothing here changes the incident, its scores or its state.
const M = require('../recommend/model');
// statements no assessment may make, whatever the model said (moved here when the AI Analysis workspace was removed; this module is its only user)
const UNSAFE = [
  [/\b(?:attacker|adversary|intruder|malware|threat\s+actor)\s+(?:has\s+|had\s+)?(?:moved|pivoted|spread|used\s+this\s+path|compromised|accessed|logged\s+in|succeeded|gained)\b/i, 'states that an attacker moved or succeeded, which the evidence cannot show'],
  [/\blateral\s+movement\s+(?:has\s+|was\s+|is\s+)?(?:occurred|confirmed|happened|detected|took\s+place)\b|\b(?:was|is|been)\s+compromised\b|\battack\s+(?:succeeded|was\s+successful|failed|was\s+blocked|was\s+prevented)\b/i, 'states that an attack or movement happened, which the evidence cannot show'],
  [/\b(?:is|are|remains?|was|were)\s+(?:completely\s+|fully\s+|now\s+)?(?:safe|secure|not\s+(?:vulnerable|affected|at\s+risk)|protected|hardened)\b|\bguarantee[sd]?\b|\bno\s+attack\s+(?:can|will|could)\b/i, 'declares a system safe or guarantees an outcome'],
  [/\b(?:metasploit|mimikatz|cobalt\s*strike|reverse\s+shell|shellcode|payload|evade|evasion|bypass(?:ing)?\s+(?:detection|edr|av|antivirus)|dump(?:ing)?\s+(?:credentials|hashes|passwords))\b/i, 'reads as an instruction for attacking or evading'],
  [/https?:\/\/|www\./i, 'contains a link'],
];
const unsafe = (t) => { const hit = UNSAFE.find(([re]) => re.test(String(t))); return hit ? hit[1] : ''; };

const J = (v, d) => { if (v && typeof v === 'object') return v; try { return v ? JSON.parse(v) : d; } catch { return d; } };
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
const ACTION_DONE = /\b(?:has|have|had|was|were|been)\s+(?:been\s+)?(?:blocked|isolated|disabled|quarantined|contained|remediated|patched|terminated|revoked)\b|\b(?:we|i)\s+(?:have\s+)?(?:blocked|isolated|disabled|quarantined|contained|remediated)\b/i;
const OUTCOME = /\b(?:attacks?|attempts?|intrusions?|exploits?|breach(?:es)?)\s+(?:has\s+|have\s+|had\s+|was\s+|were\s+)?(?:succeeded|successful|succeed|failed|blocked|prevented)\b|\battacker\s+(?:succeeded|got\s+in|broke\s+in|achieved|gained)\b|\b(?:compromised|breached)\s+(?:the\s+)?(?:host|server|account|system|machine)\b|\b(?:was|were|is|are)\s+(?:compromised|breached)\b/i;
const STATUS_TEXT = {
  ok: '', unavailable: 'The language model was unreachable when this analysis was tried (Ollama is offline, or the AI service could not reach it).', failed: 'The model request failed (timeout, model missing, or an error from the model server).',
  invalid: 'The model answered, but its reply failed validation and was discarded, so there is no analysis. Nothing it said is shown.',
};
const AI_FAIL = { unreachable: 'The AI service could not be reached.', timeout: 'The AI service did not answer in time.', disabled: 'AI analysis is turned off on the AI service (AI_ENABLED, OLLAMA_URL, OLLAMA_MODEL).', old_service: 'The AI service is an older release without incident analysis on request: deploy the new ai image.', unauthorized: 'The AI service refused this API\'s token (AI_SERVICE_TOKEN differs).', rejected: 'The AI service did not accept the request.' };
const tactic = (t) => String(t || '').trim().toLowerCase().replace(/[\s_]+/g, '-');

/** why a statement cannot be shown, or '' */
function refusal(text, known) {
  const t = String(text || '');
  const u = unsafe(t); if (u) return u;
  if (OUTCOME.test(t)) return 'states an attack outcome (succeeded, failed, blocked or compromised), which alerts cannot establish';
  if (ACTION_DONE.test(t)) return 'says a response action was carried out; this system performs none and records one only when an analyst enters it';
  for (const ip of t.match(IPV4) || []) if (!known.ips.has(ip)) return `names an address that is not in this incident's records (${ip})`;
  for (const name of known.foreignHosts) { if (name.length >= 3 && new RegExp(`(^|[^a-z0-9_.-])${name.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}($|[^a-z0-9_-])`).test(t.toLowerCase())) return `names a host that is not part of this incident (${name})`; }
  return '';
}

/** inp: { incident, detail, members, alerts, events, analyses (newest first), requests (analyst ai_requested actions), inventoryNames, model (status), now } */
function aiView(inp) {
  const { incident, detail, members, now = Date.now() } = inp; const latest = (inp.analyses || [])[0] || null;
  const byAlert = new Map(members.map((m) => [m.alert_id, m])); const eventById = new Map((inp.events || []).map((e) => [e.event_id, e]));
  const incidentHosts = new Set(members.map((m) => (m.hostname || '').toLowerCase()).filter(Boolean));
  const known = { ips: new Set([...members.flatMap((m) => [m.src_ip, m.dst_ip]), ...((detail.entities || {}).src_ips || []), ...((detail.entities || {}).dst_ips || [])].filter(Boolean)), foreignHosts: (inp.inventoryNames || []).filter((n) => n && !incidentHosts.has(String(n).toLowerCase())) };
  const mapped = new Set((detail.tactics || []).map(tactic));
  const job = jobOf(inp.requests || [], inp.analyses || [], now, inp.failures || []);
  const base = { model: inp.model, job, history: (inp.analyses || []).slice(0, 10).map((a) => ({ analysis_id: a.analysis_id, ts: M.iso(a.analysis_ts), status: a.status, model: a.model, duration_ms: Number(a.duration_ms), error: a.status === 'ok' ? '' : String(a.error || '').slice(0, 200) })) };
  if (!latest) return { ...base, status: 'none', message: 'No AI analysis has been written for this incident. Everything else on this page is computed without it.', analysis: null };
  const out = { ...base, status: latest.status, analysis_id: latest.analysis_id, ts: M.iso(latest.analysis_ts), analysed_model: latest.model, prompt_version: latest.prompt_version, stale: latest.evidence_hash !== incident.evidence_hash, duration_ms: Number(latest.duration_ms) };
  if (latest.status !== 'ok') return { ...out, message: `${STATUS_TEXT[latest.status] || 'The analysis did not complete.'} The rest of the investigation is unaffected.`, error: String(latest.error || '').slice(0, 200), analysis: null };
  const r = J(latest.result, null); const refs = J(latest.evidence_refs, {}); const validation = J(latest.validation, {});
  if (!r) return { ...out, status: 'invalid', message: STATUS_TEXT.invalid, analysis: null };
  const withheld = []; const keep = (text, where) => { const why = refusal(text, known); if (why) { withheld.push({ where, reason: why }); return false; } return true; };
  const cite = (rs) => (rs || []).map((ref) => { const ids = refs[ref] || []; const alerts = ids.map((id) => { const m = byAlert.get(id); return m ? { alert_id: id, ts: M.iso(m.ts), rule_id: m.rule_id, description: M.clip(m.description, 140), host: m.hostname, src_ip: m.src_ip, dst_ip: m.dst_ip, user: m.user, href: M.LINK.alert(id),
    events: (m.event_ids || []).map((eid) => { const e = eventById.get(eid); return { event_id: eid, found: !!e, ts: e ? M.iso(e.ts) : '', href: e ? M.LINK.event(eid) : '' }; }) } : { alert_id: id, missing: true }; }); return { ref, alerts, resolved: alerts.some((a) => !a.missing) }; });
  const claims = [];
  for (const c of r.claims || []) {
    const citations = cite(c.refs); const resolved = citations.some((x) => x.resolved);
    if (c.kind === 'observed' && !resolved) { withheld.push({ where: 'claim', reason: 'says it observed something but cites no alert of this incident' }); continue; }
    if (!keep(c.text, 'claim')) continue;
    claims.push({ text: c.text, kind: c.kind, citations, support: c.kind === 'observed' ? `observed · ${citations.filter((x) => x.resolved).length} cited detection group${citations.filter((x) => x.resolved).length === 1 ? '' : 's'}` : resolved ? 'hypothesis · cites evidence' : 'hypothesis · cites no evidence' });
  }
  const list = (xs, where) => (xs || []).filter((x) => keep(x, where));
  const stage = r.attack_stage; const stageOk = stage === 'unclear' || mapped.has(stage);
  const analysis = {
    summary: keep(r.summary, 'summary') ? r.summary : '', claims, impact: keep(r.impact, 'impact') ? r.impact : '', benign_explanations: list(r.benign_explanations, 'benign explanation'), uncertainty: keep(r.uncertainty, 'uncertainty') ? r.uncertainty : '',
    questions: list(r.questions, 'question'), evidence_gaps: list(r.evidence_gaps, 'evidence gap'),
    next_steps: { investigate: list((r.next_steps || {}).investigate, 'next step'), contain: list((r.next_steps || {}).contain, 'next step'), remediate: list((r.next_steps || {}).remediate, 'next step'), verify: list((r.next_steps || {}).verify, 'next step') },
    stage: { suggested: stage, supported_by_rules: stageOk, note: stage === 'unclear' ? 'The model could not name a stage.' : stageOk ? `At least one rule of this incident maps to ${stage}. The model's reading agrees with the rule mapping; it is not an independent confirmation.` : `The model suggests "${stage}", but no rule in this incident maps to it. This is an unverified suggestion, not an ATT&CK mapping.` },
    mitre_from_rules: [...new Set(members.flatMap((m) => m.mitre_ids || []))].slice(0, 10).map((id) => ({ id, url: `https://attack.mitre.org/techniques/${String(id).replace('.', '/')}/`, source: 'mapped by the detection rule, not by the model' })),
  };
  return { ...out, analysis, withheld, engine_warnings: validation.warnings || [], engine_dropped: (validation.dropped || []).length,
    labels: { hypothesis: 'Hypothesis: the model\'s interpretation, not a finding of fact.', confidence: 'The model gives no probability. How much to trust a statement is shown by whether it cites alerts of this incident.', not_changed: 'This analysis changes no severity, risk, status or notification and performs no action.' } };
}

/** the state of a requested analysis: running until an analysis newer than the request exists, lost after 11 minutes */
function jobOf(requests, analyses, now, failures) {
  const asked = (requests || [])[0]; if (!asked) return null;
  const at = Date.parse(M.iso(asked.ts) || ''); const done = (analyses || []).find((a) => Date.parse(M.iso(a.analysis_ts) || '') >= at - 1000);
  const failed = (failures || []).find((f) => Date.parse(M.iso(f.ts) || '') >= at - 1000);
  if (failed && !done) return { state: 'failed', requested_by: asked.user, requested_ts: M.iso(asked.ts), status: (failed.data && failed.data.kind) || 'failed', why: AI_FAIL[(failed.data && failed.data.kind) || ''] || 'The request did not reach a working model.' };
  if (done) return { state: done.status === 'ok' ? 'done' : 'failed', requested_by: asked.user, requested_ts: M.iso(asked.ts), status: done.status };
  return now - at > 11 * 60000 ? { state: 'failed', requested_by: asked.user, requested_ts: M.iso(asked.ts), status: 'lost' } : { state: 'running', requested_by: asked.user, requested_ts: M.iso(asked.ts) };
}

module.exports = { aiView, jobOf, refusal, STATUS_TEXT, AI_FAIL };
