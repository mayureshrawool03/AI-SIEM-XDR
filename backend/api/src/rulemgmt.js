'use strict';
// Pure logic of the Rules page (docs/detection-rules.md): how stored rows and the built-in catalog become the list, what is really running, what depends on what, and the export files.
// No database and no network here; tested in test/rules.test.cjs. Rule CONTENT is validated and evaluated only by the Python engine (services/processor), never here.
const BANDS = { low: [0, 6], medium: [7, 9], high: [10, 12], critical: [13, 16] };
const band = (l) => (l >= 13 ? 'critical' : l >= 10 ? 'high' : l >= 7 ? 'medium' : 'low');
const REPORT_STALE_MS = 3 * 60000;
const CUSTOM_BUNDLE = 'kavach-custom-rules/1';
const msOf = (t) => Date.parse(String(t || '').replace(' ', 'T') + 'Z');
const json = (s, d) => { try { return JSON.parse(s); } catch { return d; } };

const alertRuleId = (uid) => { const [k, v] = String(uid).split(':'); return k === 'custom' ? `sx-usr-${v}` : `wazuh-${v}`; };
const UID = /^(wazuh:[1-9]\d{0,5}|builtin:[1-9]\d{0,5}|custom:[0-9a-f]{8})$/;

/** the newest report of every processor -> what is running. state 'none' (never reported) | 'stale' | 'ok' */
function engineState(rows, now = Date.now()) {
  const fresh = (rows || []).map((r) => ({ instance: r.instance, ts: r.ts, report: json(r.report, null) })).filter((r) => r.report);
  const live = fresh.filter((r) => now - msOf(r.ts) < REPORT_STALE_MS);
  if (!live.length) {
    const last = fresh.map((r) => r.ts).sort().pop() || null;
    return { state: fresh.length ? 'stale' : 'none', last_report: last, instances: 0, live: [],
      note: fresh.length ? 'No processor has reported in the last 3 minutes: whether saved changes are running cannot be confirmed.' : 'No processor has reported which rules it runs. Check that the processor and writer are on this release and migration 026 is applied.' };
  }
  const wazuhOff = live.some((r) => r.report.wazuh_rules_on === false); const loadError = live.map((r) => r.report.load_error).find(Boolean) || '';
  return { state: 'ok', last_report: live.map((r) => r.ts).sort().pop(), instances: live.length, live, wazuh_rules_on: !wazuhOff, load_error: loadError, note: loadError };
}

/** is what a person activated what the processors run? */
function running(head, engine) {
  if (head.status !== 'enabled' && !(head.kind === 'vendored' && head.status === 'disabled')) return null;
  if (engine.state !== 'ok') return { state: 'unknown', note: engine.note };
  if (head.kind === 'vendored') {
    const id = head.rule_uid.split(':')[1];
    return engine.live.every((r) => (r.report.disabled_builtin || []).includes(id)) ? { state: 'running', note: 'Every reporting processor has switched it off.' } : { state: 'pending', note: 'Waiting for the processor to reload (about a minute).' };
  }
  const seen = engine.live.map((r) => (r.report.rules || {})[head.rule_uid]);
  const bad = seen.find((x) => x && !x.ok);
  if (bad) return { state: 'error', note: bad.error || 'the processor could not load it' };
  if (!seen.every((x) => x && Number(x.v) === Number(head.active_version))) return { state: 'pending', note: `Waiting for the processor to load version ${head.active_version} (about a minute).` };
  const matches = engine.live.reduce((n, r) => n + Number((r.report.matches || {})[head.rule_uid] || 0), 0);
  const err = engine.live.map((r) => (r.report.errors || {})[head.rule_uid]).find(Boolean);
  return err ? { state: 'error', note: `evaluation error: ${err}` } : { state: 'running', note: `version ${head.active_version}`, matches };
}

const technique = (mitre) => (id) => ({ id, name: (mitre[id] || {}).name || '' });

/** built-in catalog + managed heads -> one list. compatOf(id) is the engine's verdict on a built-in rule ({status, loaded, issues}) or undefined when the engine cannot be asked */
function buildList({ builtin, heads, compatOf, engine, fired, mitre = {} }) {
  const switches = new Map(heads.filter((x) => x.kind === 'vendored').map((x) => [x.rule_uid.split(':')[1], x]));
  const managed = heads.filter((x) => x.kind !== 'vendored' && x.kind !== 'correlation');   // rows of the removed correlator stay stored (docs/correlation-removal.md) but are never shown
  const replaced = new Set(managed.filter((x) => x.kind === 'wazuh' && x.status === 'enabled').map((x) => x.rule_uid.split(':')[1]));
  const builtinIds = new Set(builtin.map((r) => r.id));
  const rows = builtin.map((r) => {
    const sw = switches.get(r.id); const c = compatOf ? compatOf(r.id) : undefined;
    const status = c && c.loaded === false ? 'not_loaded' : replaced.has(r.id) ? 'replaced' : sw && sw.status === 'disabled' ? 'disabled' : 'enabled';
    return { uid: `builtin:${r.id}`, id: r.id, rule_id: `wazuh-${r.id}`, source: 'builtin', level: r.level, description: r.description, groups: r.groups, mitre: r.mitre, folder: '', status,
      compat: c ? c.status : 'unknown', file: r.file, noalert: r.noalert, correlation: r.correlation, parent: r.parent, running: sw && sw.status === 'disabled' ? running(sw, engine) : null, pending_changes: false, overrides_builtin: false };
  });
  for (const m of managed) {
    const compat = json(m.compat, {}); const id = m.rule_uid.split(':')[1];
    rows.push({ uid: m.rule_uid, id: m.kind === 'custom' ? m.rule_id : id, rule_id: m.rule_id, source: m.kind, level: Number(m.level), description: m.name, groups: m.groups || [], mitre: m.mitre || [], folder: m.folder || '', status: m.status,
      compat: compat.status || 'unknown', version: Number(m.version), active_version: Number(m.active_version), revision: Number(m.revision), updated: m.ts, updated_by: m.actor, running: running(m, engine),
      pending_changes: m.status === 'enabled' && Number(m.version) !== Number(m.active_version), overrides_builtin: m.kind === 'wazuh' && builtinIds.has(id) });
  }
  return rows.map((r) => ({ ...r, severity: band(r.level), fired_30d: fired[r.rule_id] || 0, techniques: r.mitre.map(technique(mitre)) }));
}

function filterList(rows, q) {
  const text = String(q.q || '').toLowerCase().slice(0, 120); const minLevel = q.level ? Number(q.level) : null;
  return rows.filter((r) => (q.status === 'deleted' ? r.status === 'deleted' : r.status !== 'deleted')
    && (!text || `${r.id} ${r.rule_id} ${r.description} ${r.groups.join(' ')} ${r.folder}`.toLowerCase().includes(text))
    && (!q.source || r.source === q.source) && (!q.status || q.status === 'deleted' || (q.status === 'changes' ? r.pending_changes : r.status === q.status))
    && (!q.severity || (Object.prototype.hasOwnProperty.call(BANDS, q.severity) && r.severity === q.severity)) && (minLevel === null || r.level >= minLevel)
    && (!q.group || r.groups.includes(q.group)) && (!q.compat || r.compat === q.compat) && (!q.folder || r.folder === q.folder)
    && (!q.mitre || (q.mitre === 'any' ? r.mitre.length > 0 : q.mitre === 'none' ? !r.mitre.length : r.mitre.some((t) => t === q.mitre || t.startsWith(q.mitre + '.'))))
    && (q.fired !== '1' || r.fired_30d > 0));
}

function sortList(rows) {
  const rank = (r) => (r.source === 'builtin' ? 1 : 0);      // managed rules first, then by how often each fired
  return rows.slice().sort((a, b) => rank(a) - rank(b) || b.fired_30d - a.fired_30d || String(a.id).localeCompare(String(b.id), undefined, { numeric: true }));
}

/** every built-in rule below `id` through if_sid (what stops matching when it is switched off) */
function builtinDescendants(builtin, id) {
  const kids = new Map();
  for (const r of builtin) for (const p of String(r.parent || '').split(',').map((x) => x.trim()).filter(Boolean)) { if (!kids.has(p)) kids.set(p, []); kids.get(p).push(r.id); }
  const out = new Set(); const stack = [id];
  while (stack.length) for (const k of kids.get(stack.pop()) || []) if (!out.has(k) && k !== id) { out.add(k); stack.push(k); }
  return [...out];
}

/** enabled managed Wazuh rules that stop working if Wazuh rule `id` (with `groups`) is no longer there */
function managedDependents(heads, uid, id, groups) {
  const others = heads.filter((x) => x.kind === 'wazuh' && x.status === 'enabled' && x.rule_uid !== uid);
  const groupAlive = (g) => others.some((o) => (o.groups || []).includes(g));
  return others.filter((o) => {
    const refs = json(o.compat, {}).refs || {};
    return [...(refs.if_sid || []), ...(refs.if_matched_sid || [])].includes(id) || [...(refs.if_group || []), ...(refs.if_matched_group || [])].some((g) => (groups || []).includes(g) && !groupAlive(g));
  }).map((o) => ({ uid: o.rule_uid, name: o.name }));
}

/** rules whose logic looks alike, found by comparing the rules themselves (given to the review, and shown to the person) */
function similarCustom(doc, others) {
  const keys = (d) => new Set([...((d.match || {}).all || []), ...((d.match || {}).any || [])].map((c) => `${c.field}|${c.op}|${JSON.stringify(c.value ?? '').toLowerCase()}`));
  const mine = keys(doc);
  return others.map((o) => {
    const theirs = keys(o.doc); const shared = [...mine].filter((k) => theirs.has(k)).length;
    const famShared = (doc.families || []).some((f) => (o.doc.families || []).includes(f));
    return { uid: o.uid, name: o.name, shared, same_logic: famShared && shared === mine.size && shared === theirs.size };
  }).filter((x) => x.shared > 0).sort((a, b) => Number(b.same_logic) - Number(a.same_logic) || b.shared - a.shared).slice(0, 5);
}

function exportWazuh(items) {
  return `<!-- KAVACH export of ${items.length} Wazuh-format rule(s). Rule content only: no authors, history or settings. -->\n` + items.map((x) => x.content.trim()).join('\n\n') + '\n';
}
function exportCustom(items) {
  return JSON.stringify({ format: CUSTOM_BUNDLE, rules: items.map((x) => ({ uid: x.uid, folder: x.folder || '', rule: json(x.content, {}) })) }, null, 2) + '\n';
}
/** an uploaded .json -> [{uid, folder, content}] */
function readCustomBundle(text) {
  const j = json(text, undefined);
  if (j === undefined) return { error: 'the file is not valid JSON' };
  const list = j && j.format === CUSTOM_BUNDLE ? j.rules : j && j.format === 'kavach-custom-rule/1' ? [{ rule: j }] : Array.isArray(j) ? j.map((rule) => ({ rule })) : null;
  if (!Array.isArray(list) || !list.length) return { error: `expected a ${CUSTOM_BUNDLE} file, or one kavach-custom-rule/1 rule` };
  if (list.length > 500) return { error: 'a file may hold at most 500 rules' };
  if (list.some((x) => !x || typeof x.rule !== 'object' || x.rule === null)) return { error: 'every entry needs a "rule" object' };
  return { items: list.map((x) => ({ uid: /^custom:[0-9a-f]{8}$/.test(x.uid || '') ? x.uid : '', folder: typeof x.folder === 'string' ? x.folder.slice(0, 60) : '', content: JSON.stringify(x.rule, null, 2) })) };
}

/** data.<path> keys found in stored events: { 'data.verb': {families:Set, n} } */
function dataPaths(rows) {
  const out = new Map();
  const walk = (o, prefix, fam, depth) => {
    for (const [k, v] of Object.entries(o)) {
      if (!/^[A-Za-z0-9_-]{1,64}$/.test(k)) continue;
      const p = `${prefix}.${k}`;
      if (v && typeof v === 'object' && !Array.isArray(v)) { if (depth < 4) walk(v, p, fam, depth + 1); continue; }
      const e = out.get(p) || { field: p, families: new Set(), n: 0 }; e.families.add(fam); e.n++; out.set(p, e);
    }
  };
  for (const r of rows) { const d = json(r.data, null); if (d && typeof d === 'object' && !Array.isArray(d)) walk(d, 'data', r.family, 1); }
  return [...out.values()].map((e) => ({ field: e.field, families: [...e.families].sort(), seen: e.n })).sort((a, b) => a.field.localeCompare(b.field)).slice(0, 300);
}

module.exports = { BANDS, band, UID, CUSTOM_BUNDLE, REPORT_STALE_MS, alertRuleId, engineState, running, buildList, filterList, sortList, builtinDescendants, managedDependents, similarCustom, exportWazuh, exportCustom, readCustomBundle, dataPaths, json };
