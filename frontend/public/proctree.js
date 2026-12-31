// Pure logic of the process pages (docs/process-tree.md): how the tree answer becomes rows, how sure each link is said to be, small labels. No DOM. Tested in frontend/test/proctree.test.cjs.
// The console never infers a link: the API does (from pid, ppid and time). This file only decides how an answer is shown, and never shows a link as stronger than the API said.
export const RANGES = [['1h', 'Last hour'], ['6h', 'Last 6 hours'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days']];
export const CONFIDENCE = {
  matched: ['matched', 'b-ok', 'Matched by pid and time. No process GUID exists, so this is an inference.'],
  ambiguous: ['ambiguous', 'b-warn', 'The pid was used by several processes; the newest one before the child was chosen. May be wrong.'],
  conflict: ['conflict', 'b-critical', 'The parent was recorded as ended before this process started. No link is drawn.'],
  unseen: ['parent not seen', 'b-muted', 'The parent was not seen: it started earlier, never called exec, or is not collected.'],
  truncated: ['more above', 'b-muted', 'More levels exist above than are shown.'],
};
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

/** an API from before the process pages, or an answer that is not a tree */
export const isOldTree = (d) => !d || typeof d !== 'object' || !d.focus || !Array.isArray(d.tree) || !Array.isArray(d.ancestors);

/** [text, class, title] for a confidence word; an unknown word is shown as it is, never as 'matched' */
export const label = (c) => (own(CONFIDENCE, c) ? CONFIDENCE[c] : [String(c || 'unknown'), 'b-muted', 'Unknown link state.']);

/** the answer -> rows to draw, top to bottom: the ancestors (root first, each one level deeper), the process itself, then its descendants depth first.
 *  The link on a row always means "how THIS process was tied to the one above it". The API records on an ancestor how the process BELOW it found it, so the links are shifted one row down here;
 *  the top row gets the reason the walk stopped (parent not seen, conflict, ...). */
export function flatten(d) {
  const rows = []; let depth = 0; const stop = d.ancestors_stop && d.ancestors_stop.confidence ? { confidence: d.ancestors_stop.confidence, gap_s: null } : null;
  const chain = [...d.ancestors, d.focus];
  chain.forEach((n, i) => { const above = i === 0 ? stop : d.ancestors[i - 1].link || null; rows.push({ role: i === chain.length - 1 ? 'focus' : 'ancestor', depth: depth++, node: n, link: above }); });
  depth -= 1;
  const walk = (list, dp) => { for (const c of list) { rows.push({ role: 'child', depth: dp, node: c, link: c.link || null }); walk(c.children || [], dp + 1); } };
  walk(d.tree, depth + 1);
  return rows;
}

/** how many columns of indentation a row gets: capped so a deep tree stays readable */
export const indent = (depth) => Math.min(depth, 12) * 18;

export const cmdText = (n, max = 160) => { const c = (n.cmdline || n.exe || n.name || '').replace(/\s+/g, ' ').trim(); return c.length > max ? c.slice(0, max - 1) + '…' : c; };
export const gapText = (s) => (s === null || s === undefined ? '' : s < 1 ? 'started with its parent' : s < 120 ? `${s} s after its parent` : s < 7200 ? `${Math.round(s / 60)} min after its parent` : `${Math.round(s / 3600)} h after its parent`);
/** a connection as one line; a protocol that was not reported is not shown */
export const connText = (c) => `${c.direction || 'outbound'} → ${c.dst_ip.includes(':') ? `[${c.dst_ip}]` : c.dst_ip}${c.dst_port ? ':' + c.dst_port : ''}${c.proto ? ' ' + c.proto : ''}`;
export const connSummary = (n) => { const c = n.connections || { total: 0, rows: [] }; return !c.total ? '' : `${c.total} connection${c.total === 1 ? '' : 's'}${c.total > c.rows.length ? ` (${c.rows.length} shown)` : ''}`; };

/** the hash of a process's tree page */
export const treeHref = (asset, id) => `#/process?asset=${encodeURIComponent(asset)}&id=${encodeURIComponent(id)}`;

/** what the list request sends: only known values */
export function listQuery(f) {
  const q = { range: RANGES.some(([v]) => v === f.range) ? f.range : '24h' };
  for (const k of ['asset', 'user', 'q']) if (typeof f[k] === 'string' && f[k].trim()) q[k] = f[k].trim().slice(0, 200);
  for (const k of ['from', 'to']) if (typeof f[k] === 'string' && !Number.isNaN(Date.parse(f[k]))) q[k] = f[k];       // an explicit period (a link from a report or an incident), as on the other pages
  if (f.severity === 'flagged') q.severity = 'flagged';
  return q;
}
