// MITRE ATT&CK page: filters and grouping without DOM (tested in frontend/test/guidance.test.cjs). Nothing here says a technique cannot occur.
export const TABS = [['overview', 'Overview'], ['techniques', 'Techniques'], ['coverage', 'Coverage'], ['unmapped', 'Unmapped']];
export const STATE_TONE = { observed: 'b-high', ready: 'b-low', unconfirmed: 'b-medium', no_telemetry: 'b-medium', unknown: 'b-critical', not_covered: 'b-muted' };
export const stateTone = (s) => STATE_TONE[s] || 'b-medium';
export const NOT_PROOF = 'No alert for a technique does not mean it cannot happen or did not happen. Detections see only some ways of carrying out a technique, and only in the telemetry that arrives.';
export const tabOf = (f) => (TABS.some(([id]) => id === f.tab) ? f.tab : 'overview');
export const techniqueId = (v) => (/^T\d{4}(\.\d{3})?$/.test(v || '') ? v : '');
export function filterTechniques(list, f) {
  const q = String(f.q || '').toLowerCase();
  return list.filter((t) => (!f.tactic || t.tactics.includes(f.tactic)) && (!f.relation || t.relation === f.relation) && (!f.severity || t.severity === f.severity) && (!f.state || t.state === f.state) && (!q || `${t.id} ${t.name} ${t.parent_name || ''}`.toLowerCase().includes(q)));
}
/** sub-techniques listed right after their parent (a parent that was not observed itself is not invented as a row) */
export function nest(list) {
  const order = []; const seen = new Set();
  for (const t of list) { if (seen.has(t.id)) continue; if (t.sub && list.some((p) => p.id === t.parent)) continue; order.push(t); seen.add(t.id); for (const c of list.filter((x) => x.parent === t.id).sort((a, b) => a.id.localeCompare(b.id))) { order.push(c); seen.add(c.id); } }
  return order;
}
export const tacticsOf = (list) => [...new Set(list.flatMap((t) => t.tactics))].sort();
