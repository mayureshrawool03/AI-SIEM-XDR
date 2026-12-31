'use strict';
// Asset criticality, environment, owner and tags (docs/assets.md). Analyst-owned data: written ONLY here, by an administrator, into siem.asset_attributes (migration 020); every change is audited with
// its before and after values. The incident engine reads it (SELECT only) to order the incident queue; it never changes severity, confidence or an alert.
const ch = require('./ch');

const CRITICALITY = ['low', 'normal', 'high', 'critical'];
const ENVIRONMENT = ['production', 'staging', 'development', 'test'];
const TAG = /^[a-z0-9][a-z0-9:_.-]{0,31}$/;
const MSG = 'asset attributes are not set up yet: apply migration 020 (db/clickhouse/migrations/020_asset_attributes.sql) and its grants';
const missing = (e) => /UNKNOWN_TABLE|doesn't exist|does not exist/i.test(String((e && e.message) || e));

/** Validates the body of an edit. Every field is optional; '' clears a field. Returns {error} or {value: patch}. */
function validate(b) {
  const out = {}; b = b || {};
  if (b.criticality !== undefined) { const v = String(b.criticality).trim().toLowerCase(); if (v && !CRITICALITY.includes(v)) return { error: 'criticality must be one of ' + CRITICALITY.join(', ') + ' (or empty to clear it)' }; out.criticality = v; }
  if (b.environment !== undefined) { const v = String(b.environment).trim().toLowerCase(); if (v && !ENVIRONMENT.includes(v)) return { error: 'environment must be one of ' + ENVIRONMENT.join(', ') + ' (or empty)' }; out.environment = v; }
  if (b.owner !== undefined) { const v = String(b.owner).trim(); if (v.length > 80 || /[\u0000-\u001f<>]/.test(v)) return { error: 'owner must be at most 80 characters, without control characters or angle brackets' }; out.owner = v; }
  if (b.tags !== undefined) {
    if (!Array.isArray(b.tags) || b.tags.length > 10) return { error: 'tags must be a list of at most 10 items' };
    const t = [...new Set(b.tags.map((x) => String(x).trim().toLowerCase()).filter(Boolean))];
    if (t.some((x) => !TAG.test(x))) return { error: 'a tag is 1-32 characters: lowercase letters, digits, and : _ . -' };
    out.tags = t;
  }
  if (b.note !== undefined) { const v = String(b.note).trim(); if (v.length > 300) return { error: 'note must be at most 300 characters' }; out.note = v; }
  if (!Object.keys(out).length) return { error: 'nothing to change: send at least one of criticality, environment, owner, tags, note' };
  return { value: out };
}

/** All attributes as a Map(asset_id -> row). `available` is false (and the map empty) when migration 020 has not been applied, so screens degrade instead of failing. */
async function all() {
  try {
    const rows = await ch.query('SELECT asset_id, criticality, environment, owner, tags, note, updated_by, updated_ts FROM siem.asset_attributes FINAL');
    return { available: true, map: new Map(rows.map((r) => [r.asset_id, r])) };
  } catch (e) { if (missing(e)) return { available: false, map: new Map() }; throw e; }
}
const shape = (r) => (r ? { criticality: r.criticality || '', environment: r.environment || '', owner: r.owner || '', tags: r.tags || [], note: r.note || '', updated_by: r.updated_by || '', updated_ts: r.updated_ts || null } : { criticality: '', environment: '', owner: '', tags: [], note: '', updated_by: '', updated_ts: null });
const brief = (r) => ['criticality', 'environment', 'owner', 'tags'].map((k) => `${k}=${Array.isArray(shape(r)[k]) ? shape(r)[k].join(',') : shape(r)[k] || '-'}`).join(' ');

/** Writes the merged row (the newest updated_ts wins). Returns {before, after}. */
async function save(id, patch, actor) {
  const cur = (await all()).map.get(id);
  const next = { ...shape(cur), ...patch };
  const row = { asset_id: id, criticality: next.criticality, environment: next.environment, owner: next.owner, tags: next.tags, note: next.note, updated_by: actor, updated_ts: ch.ts(new Date()) };
  await ch.insert('asset_attributes', [row]);
  return { before: brief(cur), after: brief(row) };
}
module.exports = { CRITICALITY, ENVIRONMENT, validate, all, save, shape, MSG, missing };
