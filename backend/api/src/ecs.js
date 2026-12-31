'use strict';
// ECS view of stored events and alerts (docs/ecs.md). Pure logic plus the schema loader. The mapping itself lives in backend/schemas/ecs_mapping.json and is applied INSIDE ClickHouse by the views
// siem.events_ecs / siem.alerts_ecs (migration 031): this file never maps anything, it only reads the views' flat rows, nests them (host.name -> {host:{name}}), formats times and describes the mapping.
// Tested in test/ecs.test.cjs.
const fs = require('fs');
const path = require('path');

const FILES = ['ecs_mapping.json', 'ecs_subset.json'];
// an explicitly configured directory is the only one used; otherwise the image layout (/app/schemas) and then the source tree
const dirs = () => (process.env.ECS_SCHEMA_DIR ? [process.env.ECS_SCHEMA_DIR] : [path.join(__dirname, '..', 'schemas'), path.join(__dirname, '..', '..', 'schemas')]);
const NOT_SET_UP = 'ECS views are not set up yet: apply migration 031 (db/clickhouse/migrations/031_ecs_views.sql).';
const MISSING_FILES = 'The ECS mapping files are not in this image (ecs_mapping.json, ecs_subset.json): rebuild the api image.';
const missing = (e) => /UNKNOWN_TABLE|doesn't exist|does not exist|ACCESS_DENIED|Not enough privileges/i.test(String((e && e.message) || e));
const VIEWS = { events: { view: 'events_ecs', idCol: 'event.id' }, alerts: { view: 'alerts_ecs', idCol: 'event.id' } };
const BLOCKED = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_EXPORT = 10000, MAX_EXPORT_DAYS = 7;
let cache = null;

/** {spec, subset} from the first directory that has both files; null when none does */
function loadSchema() {
  if (cache) return cache;
  for (const d of dirs()) {
    if (!FILES.every((f) => fs.existsSync(path.join(d, f)))) continue;
    try { cache = { spec: JSON.parse(fs.readFileSync(path.join(d, FILES[0]), 'utf8')), subset: JSON.parse(fs.readFileSync(path.join(d, FILES[1]), 'utf8')), dir: d }; return cache; } catch { /* try the next one */ }
  }
  return null;
}
const resetCache = () => { cache = null; };

const TIME = /^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d(?:\.\d+)?)$/;
/** '2027-01-15 08:00:00.000' (UTC, as ClickHouse prints it) -> '2027-01-15T08:00:00.000Z'; anything else is returned unchanged */
const isoTime = (s) => { const m = TIME.exec(String(s)); return m ? `${m[1]}T${m[2]}Z` : s; };
const empty = (v) => v === null || v === undefined || v === '' || (Array.isArray(v) && !v.length);

/** a flat view row -> the nested ECS document. Absent values (null, '', []) are omitted; date fields become ISO 8601; a name that would clash with another (a leaf that is also a parent) is kept, losslessly, under _conflicts. */
function nest(flat, dateFields = new Set()) {
  const out = Object.create(null);
  for (const [key, raw] of Object.entries(flat || {})) {
    if (empty(raw)) continue;
    const val = dateFields.has(key) ? isoTime(raw) : raw;
    const parts = key.split('.');
    if (parts.some((p) => BLOCKED.has(p) || p === '')) continue;
    let node = out; let ok = true;
    for (let i = 0; i < parts.length - 1; i++) {
      const p = parts[i];
      if (node[p] === undefined) node[p] = Object.create(null);
      if (typeof node[p] !== 'object' || Array.isArray(node[p])) { ok = false; break; }
      node = node[p];
    }
    const leaf = parts[parts.length - 1];
    if (ok && node[leaf] === undefined) node[leaf] = val;
    else { if (!out._conflicts) out._conflicts = Object.create(null); out._conflicts[key] = val; }          // never overwritten or dropped: the spec validator forbids such names, this is the safety net
  }
  return JSON.parse(JSON.stringify(out));
}
/** the flat row without absent values; date fields are ISO 8601 in UTC (with the Z), exactly as in the nested document */
const flatten = (flat, dateFields = new Set()) => Object.fromEntries(Object.entries(flat || {}).filter(([, v]) => !empty(v)).map(([k, v]) => [k, dateFields.has(k) ? isoTime(v) : v]));
const dateFieldsOf = (subset) => new Set(Object.entries((subset && subset.fields) || {}).filter(([, f]) => f.type === 'date').map(([k]) => k));

// ------------------------------------------------------------------ describing the mapping (everything comes from the spec)
const pathText = (p) => `data.${p.join('.')}`;
function sourceText(e, spec) {
  const fam = e.families ? ` (${e.families.join(', ')} events)` : '';
  let how;
  if ('const' in e) how = `the constant ${e.const}`;
  else if ('const_for' in e) how = `the constant ${e.const_for}`;
  else if ('col' in e) how = `stored column ${e.col}${e.zero_null ? '; omitted when 0' : ''}${e.when_col ? `; only when it starts with ${e.when_col.starts_with}` : ''}`;
  else if ('ip' in e) how = `stored column ${e.ip}, only when it is a valid IP address`;
  else if ('array' in e) how = `stored column ${e.array}`;
  else if ('data' in e) how = (Array.isArray(e.data[0]) ? e.data : [e.data]).map(pathText).join(' or ') + (e.when_data ? `; only when ${pathText(e.when_data.path)} starts with ${e.when_data.starts_with}` : '');
  else how = (spec.builders || {})[e.builder] || `derived (${e.builder})`;
  return { how: how + fam, families: e.families || [], doc: e.doc || '' };
}
function describeView(spec, subset, which) {
  const byName = new Map();
  for (const e of spec.fields[which]) { if (!byName.has(e.ecs)) byName.set(e.ecs, []); byName.get(e.ecs).push(e); }
  const fields = [...byName.entries()].map(([name, es]) => {
    const f = (subset.fields || {})[name]; const custom = es[0].custom;
    return { ecs: name, type: custom || (f && f.type) || '', array: !!(f && f.array), level: custom ? 'custom' : (f && f.level) || '', sources: es.map((e) => sourceText(e, spec)) };
  });
  const when = (r) => [r.family ? `family ${r.family.join(' / ')}` : '', r.group_any ? `rule group ${r.group_any.join(' / ')}` : '', r.data ? `${pathText(r.data.path)} ${r.data.equals !== undefined ? '= ' + r.data.equals : 'is ' + r.data.in.join(' / ')}` : ''].filter(Boolean).join(' and ') || 'anything else';
  const classify = (spec.classify[which] || []).map((r) => ({ when: when(r), category: r.category || [], type: r.type || [], outcome: r.outcome || '' }));
  const unmapped = Object.entries((spec.unmapped || {})[which] || {}).map(([name, why]) => ({ name, why }));
  return { view: spec.views[which].view, fields, classify, unmapped };
}
function describe(spec, subset) {
  return { ecs_version: spec.ecs_version, source: subset.source, source_sha256: subset.source_sha256, views: { events: describeView(spec, subset, 'events'), alerts: describeView(spec, subset, 'alerts') } };
}

module.exports = { loadSchema, resetCache, nest, flatten, isoTime, describe, dateFieldsOf, missing, VIEWS, NOT_SET_UP, MISSING_FILES, MAX_EXPORT, MAX_EXPORT_DAYS };
