// Pure logic of the Rules pages (no DOM). Tested in frontend/test/rules.test.cjs. The console never decides whether a rule is valid or matches: the engine does.
export const SOURCE = { builtin: 'Built-in Wazuh', wazuh: 'Wazuh (managed)', custom: 'Custom' };
export const STATUS = {
  enabled: ['Enabled', 'b-ok'], disabled: ['Disabled', 'b-muted'], draft: ['Draft · not active', 'b-medium'], deleted: ['Deleted', 'b-muted'],
  replaced: ['Replaced by a console rule', 'b-muted'], not_loaded: ['Not loaded', 'b-high'],
};
export const COMPAT = {
  supported: ['Supported', 'b-ok', 'Every part of the rule is evaluated.'], partial: ['Partial', 'b-medium', 'It runs, but differs from Wazuh in the listed ways.'],
  unsupported: ['Unsupported', 'b-high', 'It uses behaviour this engine does not have. It cannot be enabled.'], invalid: ['Invalid', 'b-critical', 'It cannot be saved.'], unknown: ['Unknown', 'b-muted', 'The rule engine could not be asked.'],
};
export const RUNNING = { running: ['Running', 'b-ok'], pending: ['Waiting to be loaded', 'b-medium'], error: ['Not running: error', 'b-critical'], unknown: ['Cannot confirm', 'b-muted'] };
export const label = (map, key) => (Object.prototype.hasOwnProperty.call(map, key) ? map[key] : [String(key || '—'), 'b-muted']);
export const SEVERITY_LEVELS = [['', 'Choose a severity'], [3, 'Low (level 3)'], [5, 'Low (level 5)'], [7, 'Medium (level 7)'], [9, 'Medium (level 9)'], [10, 'High (level 10)'], [12, 'High (level 12)'], [13, 'Critical (level 13)'], [15, 'Critical (level 15)']];
export const NO_VALUE_OPS = ['exists', 'not_exists'];
export const CUSTOM_FORMAT = 'kavach-custom-rule/1';

export const WAZUH_TEMPLATE = (id) => `<group name="local,">
  <rule id="${id || 100001}" level="">
    <if_sid>5716</if_sid>
    <match>Failed password</match>
    <description>Describe what this rule detects</description>
  </rule>
</group>
`;

/** the guided form's state <-> the rule document. A key the form does not know keeps the person in JSON view, so nothing is ever dropped silently */
export function blankForm() {
  return { name: '', description: '', severity: '', families: [], all: [{ field: '', op: 'equals', value: '' }], any: [], exclude: [], useThreshold: false, count: 5, window_s: 300, group_by: '', mitre: '', groups: '', recommendation: '' };
}
const listText = (v) => (Array.isArray(v) ? v.join(', ') : v === undefined || v === null ? '' : String(v));
const splitList = (s) => String(s || '').split(',').map((x) => x.trim()).filter(Boolean);
const condOut = (c) => {
  const out = { field: String(c.field || '').trim(), op: c.op };
  if (!NO_VALUE_OPS.includes(c.op)) out.value = ['in', 'cidr', 'not_cidr'].includes(c.op) ? splitList(c.value) : String(c.value ?? '');
  return out;
};
const filled = (c) => String(c.field || '').trim() || String(c.value || '').trim();

export function toDocument(f) {
  const d = { format: CUSTOM_FORMAT, name: f.name.trim(), description: f.description.trim() };
  if (f.severity !== '' && f.severity !== null && f.severity !== undefined) d.severity = Number(f.severity);
  d.families = f.families.slice(); d.match = {};
  const all = f.all.filter(filled).map(condOut); const any = f.any.filter(filled).map(condOut);
  if (all.length) d.match.all = all; if (any.length) d.match.any = any;
  const ex = f.exclude.map((g) => g.filter(filled).map(condOut)).filter((g) => g.length); if (ex.length) d.exclude = ex;
  if (f.useThreshold) d.threshold = { count: Number(f.count), window_s: Number(f.window_s), group_by: splitList(f.group_by) };
  if (splitList(f.mitre).length) d.mitre = splitList(f.mitre);
  if (splitList(f.groups).length) d.groups = splitList(f.groups);
  if (f.recommendation.trim()) d.recommendation = f.recommendation.trim();
  return d;
}

const FORM_KEYS = ['format', 'name', 'description', 'severity', 'families', 'match', 'exclude', 'threshold', 'mitre', 'groups', 'recommendation'];
/** -> { form } or { error } when the guided form cannot hold the document exactly */
export function fromDocument(text) {
  let d; try { d = typeof text === 'string' ? JSON.parse(text) : text; } catch (e) { return { error: 'This is not valid JSON: ' + e.message }; }
  if (!d || typeof d !== 'object' || Array.isArray(d)) return { error: 'A rule is a JSON object.' };
  const extra = Object.keys(d).filter((k) => !FORM_KEYS.includes(k));
  const m = d.match || {};
  const conds = (list) => (Array.isArray(list) && list.every((c) => c && typeof c === 'object' && !Array.isArray(c) && Object.keys(c).every((k) => ['field', 'op', 'value'].includes(k))) ? list.map((c) => ({ field: String(c.field || ''), op: String(c.op || 'equals'), value: listText(c.value) })) : null);
  const all = conds(m.all || []); const any = conds(m.any || []); const ex = (d.exclude || []);
  if (extra.length || Object.keys(m).some((k) => !['all', 'any'].includes(k)) || !all || !any || !Array.isArray(ex) || ex.some((g) => !conds(g)) || (d.families && !Array.isArray(d.families))
    || [].concat(m.all || [], m.any || []).some((c) => Array.isArray(c.value) && c.value.some((v) => String(v).includes(',')))) return { error: 'The guided form cannot show this document without losing part of it. Keep editing it as JSON.' };
  const t = d.threshold || null;
  return { form: { ...blankForm(), name: String(d.name || ''), description: String(d.description || ''), severity: d.severity ?? '', families: d.families || [], all: all.length ? all : [], any, exclude: ex.map(conds),
    useThreshold: !!t, count: t ? t.count : 5, window_s: t ? t.window_s : 300, group_by: t ? listText(t.group_by) : '', mitre: listText(d.mitre), groups: listText(d.groups), recommendation: String(d.recommendation || '') } };
}

/** the fields offered for the chosen event types: common ones, documented data fields, and data fields really seen in stored events */
export function fieldOptions(catalog, families) {
  if (!catalog) return [];
  const out = catalog.common.map((c) => ({ value: c.name, note: c.help }));
  const seen = new Map((catalog.discovered || []).filter((x) => !families.length || x.families.some((f) => families.includes(f))).map((x) => [x.field, x.seen]));
  for (const f of families) for (const k of catalog.data[f] || []) if (!out.some((o) => o.value === k)) out.push({ value: k, note: seen.has(k) ? `documented · seen in stored ${f} events` : k.includes('<') ? `documented for ${f}: replace <name>` : `documented for ${f} · not in the recent sample` });
  for (const [k] of seen) if (!out.some((o) => o.value === k)) out.push({ value: k, note: 'seen in stored events' });
  return out;
}

// The console and the API ship as separate images. An API from before the Rules pages answers /rules without these parts (or knows no such rule uid): say that, never crash on it.
export const OLD_API = 'The API service is older than this console, so the Rules page cannot work yet. Rebuild and redeploy the api service from this release (also processor, writer and ai), apply migration 026, then reload. Detection is not affected by this message.';
export const isOldList = (d) => !d || !d.engine || !Array.isArray(d.techniques);
export const isOldDetail = (d) => !d || !d.engine || !d.rule || !d.rule.uid;

export function enginebanner(engine, compatNote, setup) {
  if (setup) return { tone: 'setup', text: setup };
  if (compatNote) return { tone: 'unavailable', text: compatNote };
  if (engine && engine.state === 'stale') return { tone: 'stale', text: engine.note };
  if (engine && engine.state === 'none') return { tone: 'stale', text: engine.note };
  if (engine && engine.wazuh_rules_on === false) return { tone: 'off', text: 'Wazuh rules are switched off on the processor: managed and built-in Wazuh rules do not run. Custom rules do.' };
  return null;
}

export function importSummary(r) {
  const t = r.tally || {}; const parts = [];
  if (t.create) parts.push(`${t.create} new`); if (t.new_version) parts.push(`${t.new_version} new version(s)`); if (t.skipped_exists) parts.push(`${t.skipped_exists} already exist (skipped)`); if (t.rejected) parts.push(`${t.rejected} rejected`);
  const bad = (r.rules || []).filter((x) => x.status === 'unsupported').length; if (bad) parts.push(`${bad} unsupported: they can be kept as drafts but not enabled`);
  return parts.join(' · ') || 'nothing to import';
}

export const IMPORT_ACTION = { create: 'Will be added as a draft', new_version: 'Will be saved as a new version (not activated)', skipped_exists: 'Skipped: already exists', rejected: 'Rejected' };
export const MAX_FILE = 512 * 1024;
export function fileProblem(file) {
  if (!file) return 'Choose a file.';
  if (!/\.(xml|json)$/i.test(file.name)) return 'Only .xml (Wazuh rules) and .json (custom rules) files can be imported.';
  if (file.size > MAX_FILE) return `The file is larger than ${MAX_FILE / 1024} KB.`;
  return file.size ? '' : 'The file is empty.';
}

/** one line of a match explanation, from either a Wazuh condition or a custom condition */
export function conditionRow(c) {
  if (c.clause !== undefined) return { where: c.clause, field: c.field, test: `${c.op} ${Array.isArray(c.expected) ? c.expected.join(', ') : c.expected ?? ''}`.trim(), value: c.actual, passed: c.passed };
  return { where: c.negate ? 'must not match' : 'must match', field: c.field, test: `${c.kind ? c.kind + ' ' : ''}${c.pattern}`, value: c.value, passed: c.passed, found: c.found };
}
