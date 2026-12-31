// Pure logic of the ECS pages (docs/ecs.md): grouping a record's ECS fields, sanitising the export request, small labels. No DOM. Tested in frontend/test/ecs.test.cjs.
// The console never maps anything: ClickHouse views do (migration 031, generated from backend/schemas/ecs_mapping.json); the API hands out their rows. This file only decides how they are shown.
export const RANGES = [['1h', 'Last hour'], ['6h', 'Last 6 hours'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days']];
export const INDEXES = [['events', 'Events'], ['alerts', 'Alerts']];
export const MAX_EXPORT = 10000;
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

/** an API from before the ECS pages */
export const isOldSchema = (d) => !d || !d.views || !d.views.events || !Array.isArray(d.views.events.fields);

/** ECS namespaces first in the order analysts look for them, then anything else, then the custom kavach.* fields last */
const ORDER = ['@timestamp', 'ecs', 'event', 'message', 'tags', 'host', 'agent', 'user', 'source', 'destination', 'network', 'process', 'file', 'log', 'container', 'orchestrator', 'http', 'rule', 'threat', 'related'];
const rank = (ns) => { const i = ORDER.indexOf(ns); return ns === 'kavach' ? 1000 : i < 0 ? 500 : i; };
export const namespaceOf = (key) => (key === '@timestamp' ? '@timestamp' : String(key).split('.')[0]);

/** the flat ECS record -> [{ns, rows: [{key, value}]}] in reading order; absent values never appear */
export function groupFlat(flat) {
  const groups = new Map();
  for (const [key, value] of Object.entries(flat || {})) {
    if (value === null || value === undefined || value === '' || (Array.isArray(value) && !value.length)) continue;
    const ns = namespaceOf(key);
    if (!groups.has(ns)) groups.set(ns, []);
    groups.get(ns).push({ key, value });
  }
  return [...groups.entries()].sort((a, b) => rank(a[0]) - rank(b[0]) || a[0].localeCompare(b[0])).map(([ns, rows]) => ({ ns, rows: rows.sort((a, b) => a.key.localeCompare(b.key)) }));
}
export const valueText = (v) => (Array.isArray(v) ? v.join(', ') : String(v));      // false and 0 are values: they are shown

/** the export request for the current form: only known values are sent */
export function exportQuery(f) {
  const q = { index: own({ events: 1, alerts: 1 }, f.index || '') ? f.index : 'events', range: RANGES.some(([v]) => v === f.range) ? f.range : '1h' };
  const limit = parseInt(f.limit, 10);
  q.limit = Number.isFinite(limit) ? Math.min(Math.max(limit, 1), MAX_EXPORT) : 1000;
  if (q.index === 'events' && typeof f.family === 'string' && /^[a-z][a-z0-9._]{0,39}$/.test(f.family.trim())) q.family = f.family.trim();
  if (typeof f.asset === 'string' && f.asset.trim()) q.asset = f.asset.trim().slice(0, 200);
  if (typeof f.rule === 'string' && f.rule.trim()) q.rule = f.rule.trim().slice(0, 200);
  return q;
}
export const typeLabel = (f) => `${f.type}${f.array ? ' (list)' : ''}`;
export const LEVEL_NOTE = { core: 'ECS core field', extended: 'ECS extended field', custom: 'KAVACH field (not part of ECS)' };
/** one sentence for a field's source(s) */
export const sourceLines = (f) => (f.sources || []).map((s) => s.how);
export const sourceLink = (d) => (d && typeof d.source === 'string' && /^https:\/\/raw\.githubusercontent\.com\/elastic\/ecs\//.test(d.source) ? d.source.replace('raw.githubusercontent.com/elastic/ecs/', 'github.com/elastic/ecs/blob/').replace(/\/generated\/ecs\/ecs_flat\.yml$/, '/generated/ecs/ecs_flat.yml') : '');
