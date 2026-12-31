// Blast Radius page: the parts that need no DOM (address parameters, the incident list query, labels). Tested in frontend/test/blast.test.cjs.
export const RANGES = [['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['30d', 'Last 30 days']];
export const STATUSES = [['open', 'Open incidents'], ['all', 'All incidents']];
const ID = /^[A-Za-z0-9._-]{1,40}$/;
export const CENTERS = [['incident', 'An incident'], ['host', 'A host'], ['account', 'An account'], ['address', 'A network address']];
const ENTITY_ID = /^[A-Za-z0-9._:@\-/ ]{1,200}$/;
export const LIMITS = [40, 80, 120, 160, 200, 240, 280, 300];
/** address -> the page state; unknown values are dropped, so an edited link can only select what exists */
export function filtersOf(f = {}) {
  const lim = parseInt(f.bl, 10);
  return { range: RANGES.some((r) => r[0] === f.range) ? f.range : '7d', status: STATUSES.some((s) => s[0] === f.status) ? f.status : 'open', incident: ID.test(String(f.incident || '')) ? String(f.incident) : '', etype: ['host', 'account', 'address'].includes(f.etype) && ENTITY_ID.test(String(f.eid || '')) ? f.etype : '', eid: ['host', 'account', 'address'].includes(f.etype) && ENTITY_ID.test(String(f.eid || '')) ? String(f.eid).trim() : '', limit: LIMITS.includes(lim) ? lim : 0,
    blast: { bt: f.bt, bf: f.bf, bk: f.bk, bfrom: f.bfrom, bto: f.bto, bq: f.bq, bn: f.bn } };
}
/** the query of GET /incidents for this scope */
export const listQuery = (c) => `?status=${c.status === 'all' ? 'all' : 'open'}&range=${c.range}&sort=updated&limit=100`;
export const optionText = (r) => `${String(r.title || r.incident_id).slice(0, 70)} (${r.severity || 'severity not set'}, ${r.alert_count} alert${Number(r.alert_count) === 1 ? '' : 's'})`;
export const safeLink = (href) => (/^#\/[a-z0-9-]+(\?[A-Za-z0-9_.~%&=:,+\-]*)?$/i.test(String(href || '')) ? String(href) : '#/incidents');
/** the API call for the centre the address names: an entity view needs a type and an id, an incident view an incident id */
export const centerOf = (c) => (c.etype && c.eid ? { kind: 'entity', type: c.etype, id: c.eid, path: `/blast/entity?type=${c.etype}&id=${encodeURIComponent(c.eid)}&range=${c.range}${c.limit ? '&limit=' + c.limit : ''}` } : c.incident ? { kind: 'incident', id: c.incident, path: `/incident/${encodeURIComponent(c.incident)}/blast${c.limit ? '?limit=' + c.limit : ''}` } : null);
export const entityHref = (e, c) => `#/blast?etype=${encodeURIComponent(e.type)}&eid=${encodeURIComponent(e.id)}&range=${c.range}`;
