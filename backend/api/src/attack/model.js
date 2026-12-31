'use strict';
// MITRE ATT&CK mapping and coverage (docs/mitre-attack.md). Pure.
//  * A technique is attached to evidence only because the record carries it (a rule's own metadata, a UEBA finding) or because an incident or response action is linked to such a record.
//  * Coverage says what could be detected, never what cannot happen. "No detection" and "no telemetry" are different, and "no alerts" never means a technique did not occur.
const crypto = require('crypto');
const fs = require('fs');
const M = require('../recommend/model');
const CATALOG = require('./detections.json');

const MAP_FILE = process.env.MITRE_MAP || '/srv/ruleset/mitre_map.json';
let cached = null;
function techniques() {
  if (cached) return cached;
  try { cached = JSON.parse(fs.readFileSync(MAP_FILE, 'utf8')); } catch { cached = {}; }
  return cached;
}
const useMap = (map) => { cached = map; };
const VERSION_RE = /^v?\d{1,2}(\.\d{1,2})?$/;
/** what scripts/build-mitre-map.py recorded beside the map, only while it still describes this exact file -> { attack_version, built_at } or null */
function recordedVersion(file = MAP_FILE) {
  try {
    const meta = JSON.parse(fs.readFileSync(file.replace(/\.json$/, '.meta.json'), 'utf8'));
    return VERSION_RE.test(meta.attack_version) && meta.map_sha256 === crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex') ? meta : null;
  } catch { return null; }
}
/** the version is the one recorded when the map was built from a MITRE release; failing that, what an administrator states (ATTACK_VERSION). It is never guessed */
function version(env = process.env, meta = recordedVersion()) {
  const v = String(env.ATTACK_VERSION || '').trim().slice(0, 20); const n = Object.keys(techniques()).length;
  if (meta && n) return { version: meta.attack_version, mapped_techniques: n, note: `Recorded when the technique map (${n} techniques) was built from a MITRE ATT&CK release.${VERSION_RE.test(v) && v.replace(/^v/, '') !== meta.attack_version.replace(/^v/, '') ? ` ATTACK_VERSION says ${v}; the recorded version is shown.` : ''}` };
  return { version: /^v?\d{1,2}(\.\d{1,2})?$/.test(v) ? v : '', mapped_techniques: n,
    note: !n ? 'The bundled technique map could not be read, so names and tactics are unavailable.' : /^v?\d{1,2}(\.\d{1,2})?$/.test(v) ? 'Version as stated by ATTACK_VERSION on the API service. The bundled map itself does not record it.' : `ATT&CK version not recorded: the bundled map (${n} techniques) does not say which release it came from. An administrator can state it with ATTACK_VERSION.` };
}
const tacticName = (t) => String(t).replace(/-/g, ' ').replace(/\b\w/g, (m) => m.toUpperCase());
const ID = /^T\d{4}(\.\d{3})?$/;
function describe(id) {
  const t = techniques()[id]; const parent = id.includes('.') ? id.split('.')[0] : '';
  return { id, name: t ? t.name : '', known: !!t, parent, parent_name: parent && techniques()[parent] ? techniques()[parent].name : '', sub: !!parent, tactics: t ? (t.tactics || []).map(tacticName) : [],
    url: ID.test(id) ? `https://attack.mitre.org/techniques/${id.replace('.', '/')}/` : '' };
}

const CONF = ['low', 'medium', 'high'];
/** how a technique was attached to a record, by source */
function mappingOf(source, ruleId = '') {
  if (source === 'alerts') {
    if (/^sx-/.test(ruleId)) return { relation: 'direct', confidence: 'high', why: 'A detection written for this platform names this technique.' };
    if (/^wazuh-/.test(ruleId)) return { relation: 'direct', confidence: 'medium', why: 'The detection rule\'s own metadata (upstream Wazuh ruleset) names this technique. A rule match is not proof that the technique was used.' };
    return { relation: 'inferred', confidence: 'low', why: 'The alert comes from a statistical or AI detector, which names the technique as a possibility.' };
  }
  if (source === 'ueba') return { relation: 'inferred', confidence: 'low', why: 'A behaviour anomaly is consistent with this technique. An anomaly is not evidence that it was used.' };
  if (source === 'incidents') return { relation: 'inferred', confidence: 'medium', why: 'An alert inside this incident names the technique. The incident as a whole may be about more.' };
  return { relation: 'inferred', confidence: 'low', why: 'This response action is linked to an alert or incident that names the technique. It records what people did, not attacker behaviour.' };
}

const worst = (items) => items.reduce((a, i) => (!i.severity ? a : !a || M.rankSev(i.severity) < M.rankSev(a) ? i.severity : a), '');
/** the evidence items of one technique -> its summary. Response actions are context: they count as evidence of response, not of attacker behaviour */
function summarise(id, items) {
  const behaviour = items.filter((i) => i.source !== 'response' && i.status !== 'false_positive'); const open = behaviour.filter((i) => i.open);
  const hosts = new Map(); for (const i of behaviour) for (const h of i.hosts) hosts.set(h.id || h.name, h);
  const count = (s) => items.filter((i) => i.source === s).length;
  return { ...describe(id), severity: worst(open.length ? open : behaviour), open: open.length, relation: behaviour.some((i) => i.relation === 'direct') ? 'direct' : behaviour.length ? 'inferred' : 'unmapped',
    confidence: behaviour.length ? CONF[Math.max(...behaviour.map((i) => CONF.indexOf(i.confidence)))] : '', hosts: [...hosts.values()], alerts: items.filter((i) => i.source === 'alerts').reduce((a, i) => a + (i.count || 0), 0),
    by_source: { alerts: count('alerts'), incidents: count('incidents'), ueba: count('ueba'), response: count('response') }, last_ts: behaviour.reduce((a, i) => (i.last_ts > a ? i.last_ts : a), ''), observed: behaviour.length > 0 };
}

const COVERAGE = {
  observed: ['Observed', 'At least one stored record in this range is mapped to it.'],
  ready: ['Detection in place, nothing observed', 'A detection for it exists and the kind of telemetry it needs is being received. This does not mean the technique has not happened: a detection sees only some ways of doing it.'],
  unconfirmed: ['Detection exists, log source unconfirmed', 'A rule exists that needs a particular log source. General logs arrive, but the platform cannot tell whether that source is among them.'],
  no_telemetry: ['Telemetry not received', 'A detection exists, but the telemetry it needs was not received.'],
  unknown: ['Coverage unknown', 'Whether the needed telemetry arrives could not be read.'],
  not_covered: ['No detection', 'Nothing in this platform detects it. It can occur without any alert.'],
};
const GENERIC = 'generic_logs';
function wazuhTelemetry(rule) {
  const g = rule.groups || [];
  if (g.includes('web') || g.includes('accesslog')) return 'web_logs';
  if (g.includes('windows') || /windows|sysmon/i.test(rule.file || '')) return 'windows_events';
  if (g.some((x) => /^authentication|^sshd$|^pam$|^invalid_login$/.test(x))) return 'auth_logs';
  return GENERIC;
}
/** all detections that name a technique: platform rules, UEBA and the Wazuh rules that can raise an alert -> Map(technique -> [detection]) */
function detectionsByTechnique(wazuhRules, minLevel = 3) {
  const out = new Map(); const add = (t, d) => (out.get(t) || out.set(t, []).get(t)).push(d);
  for (const d of CATALOG.native) for (const t of d.mitre) add(t, { id: d.id, name: d.name, kind: 'platform rule', telemetry: d.telemetry });
  for (const d of CATALOG.ueba) for (const t of d.mitre) add(t, { id: d.id, name: d.name, kind: 'behaviour (UEBA)', telemetry: d.telemetry });
  for (const r of wazuhRules || []) if (!r.noalert && r.level >= minLevel) for (const t of r.mitre) add(t, { id: 'wazuh-' + r.id, name: r.description, kind: 'Wazuh rule', telemetry: [wazuhTelemetry(r)] });
  return out;
}
/** -> coverage state of one technique from its detections and what telemetry arrives. telemetry: { key: { state: 'receiving'|'none'|'unavailable' } } */
function coverageState(observed, detections, telemetry) {
  if (observed) return 'observed';
  if (!detections.length) return 'not_covered';
  const state = (k) => (telemetry[k] || {}).state || 'unavailable';
  if (detections.some((d) => d.telemetry.some((k) => k !== GENERIC && state(k) === 'receiving'))) return 'ready';
  if (detections.some((d) => d.telemetry.includes(GENERIC)) && state('host_logs') === 'receiving') return 'unconfirmed';
  if (detections.some((d) => d.telemetry.some((k) => state(k === GENERIC ? 'host_logs' : k) === 'unavailable'))) return 'unknown';
  return 'no_telemetry';
}

module.exports = { recordedVersion, CATALOG, COVERAGE, GENERIC, version, describe, mappingOf, summarise, wazuhTelemetry, detectionsByTechnique, coverageState, techniques, useMap, tacticName, worst, ID };
